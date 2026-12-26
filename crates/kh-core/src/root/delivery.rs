//! Delivering one key's value to one service: what the owner may allow, and the document the owner signs.
//! Decision 0007.
//!
//! These rules go by names alone. What only the machine knows (who can change the unit, its programs or the folders
//! above them) is checked by the helper.

use super::command::{ALARM_PATHS, under};
use super::policy::{Section, is_account, plain_path};
use super::run::is_hex32;
use super::shown::check_line;
use crate::id::{DeliveryId, HostId, IdentityId, KeyId};
use crate::text::{TextField, validate};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// The step-up that approves a delivery.
pub const DELIVERY_APPROVE_ACTION: &str = "delivery.approve";
/// The step-up that approves the deliveries of a key's new value, all at once.
pub const DELIVERY_RENEW_ACTION: &str = "delivery.renew";
/// The most deliveries that one signature can approve.
pub const MAX_RENEWED: usize = 64;
/// The version of the document's form.
pub const DELIVERY_VERSION: u32 = 1;
/// The most bytes a delivery document may have.
pub const MAX_DELIVERY_DOC_BYTES: usize = 32 * 1024;
/// The most deliveries that a machine's rules may list.
pub const MAX_DELIVERIES: usize = 64;
/// The most files, groups or ports that a document may name of each kind.
pub const MAX_FACTS: usize = 64;

/// One key that may go to one service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryRule {
    /// The key whose value is delivered. Its id counts, so giving another key the same name changes nothing.
    pub key: KeyId,
    /// What the key was called when the owner wrote the rule.
    pub key_name: String,
    /// The systemd unit of the service, such as `site.service`.
    pub service: String,
    /// Where the service finds the value.
    pub to: Target,
    /// Whether the helper restarts the service once the value is there.
    pub restart: bool,
}

/// Where a value goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "as", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    /// A systemd credential, which only the service can read.
    Credential {
        /// The file's name under `$CREDENTIALS_DIRECTORY`.
        name: String,
    },
    /// A file, for a service that can't read credentials.
    File {
        /// Its absolute path.
        path: String,
        /// Who may read it, besides root.
        reader: Reader,
    },
}

/// Who may read a delivered file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reader {
    /// This user, who owns the file. Its mode is 0400.
    User(String),
    /// This group. Root owns the file, and its mode is 0440.
    Group(String),
}

impl Reader {
    /// The name of the user or group.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::User(n) | Self::Group(n) => n,
        }
    }
}

/// Whether this is the full name of a system service that a value may be delivered to.
fn is_service(name: &str) -> Result<(), &'static str> {
    // What the machine or the helper itself stands on. `user@` runs whatever a person starts.
    const NEVER: &[&str] = &[
        "auditd",
        "dbus",
        "dbus-broker",
        "emergency",
        "polkit",
        "rescue",
        "ssh",
        "sshd",
        "user",
        "user-runtime-dir",
    ];
    let Some(stem) = name.strip_suffix(".service") else {
        return Err("the service must be written with .service at its end");
    };
    if stem.is_empty()
        || name.len() > 128
        || stem.starts_with(['-', '.', '@'])
        || stem.ends_with('@')
        || !stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.@:-".contains(&b))
    {
        return Err("that is not the name of a service");
    }
    let family = stem.split('@').next().unwrap_or_default();
    if NEVER.contains(&family) || family.starts_with("systemd-") || family.starts_with("kh-hostd") {
        return Err("it belongs to the system");
    }
    Ok(())
}

/// Whether a value may be written to this path at all. The helper refuses more, such as a file that it didn't write.
fn check_path(path: &str) -> Result<(), &'static str> {
    const NEVER: &[&str] = &[
        "/bin",
        "/boot",
        "/dev",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/sys",
        "/tmp",
        "/usr",
        "/var/run",
        "/var/spool",
        "/var/tmp",
        "/etc/systemd",
        "/etc/keyholder",
        "/etc/ld.so.conf.d",
        "/etc/profile.d",
        "/etc/udev",
        "/etc/modprobe.d",
        "/etc/modules-load.d",
        "/etc/init.d",
        "/etc/audit",
    ];
    if !plain_path(path) || path == "/" {
        return Err("the file must be a plain absolute path");
    }
    let mut parts = path[1..].split('/');
    let top = parts.next().unwrap_or_default();
    let depth = path.matches('/').count();
    if NEVER.iter().chain(ALARM_PATHS).any(|n| under(path, n))
        || top.starts_with("lib")
        || (top == "etc" && parts.next().is_some_and(|p| p.starts_with("cron")))
        // Straight in `/`, `/etc` or `/var`, where only the system's own files belong.
        || depth == 1
        || (depth == 2 && matches!(top, "etc" | "var"))
        || path.split('/').any(|p| p.starts_with("authorized_keys"))
    {
        return Err("the file is in a place that belongs to the system");
    }
    Ok(())
}

impl DeliveryRule {
    fn check(&self) -> Result<(), &'static str> {
        if validate(TextField::KeyRef, &self.key_name).is_err()
            || check_line(&self.key_name).is_err()
        {
            return Err("the key's name can't be shown");
        }
        is_service(&self.service)?;
        match &self.to {
            Target::Credential { name } => {
                let plain = |b: u8| b.is_ascii_alphanumeric() || b"_.-".contains(&b);
                if !(1..=64).contains(&name.len())
                    || name.starts_with(['.', '-'])
                    || !name.bytes().all(plain)
                {
                    return Err(
                        "a credential's name is letters, digits, dots, dashes and underscores",
                    );
                }
            }
            Target::File { path, reader } => {
                check_path(path)?;
                if !is_account(reader.name()) {
                    return Err(
                        "the file needs a user or a group that may read it, and that can't be root",
                    );
                }
            }
        }
        Ok(())
    }

    /// What stays allowed while `new` waits for the console. A rule changed in any way but a dropped restart keeps its
    /// old form, so a service doesn't lose its value over a rule that nobody has accepted yet.
    #[must_use]
    pub(crate) fn narrower(&self, new: &Self) -> Self {
        Self {
            restart: self.restart && new.restart,
            ..self.clone()
        }
    }
}

/// Checks the deliveries of a section, each alone and against each other and the accounts of the AIs. Returns the name of the
/// one that is wrong.
pub(crate) fn check_all(section: &Section) -> Result<(), (String, &'static str)> {
    let mut taken: BTreeMap<(&str, &str), &str> = BTreeMap::new();
    for (name, rule) in &section.deliveries {
        let err = |why| (name.clone(), why);
        if !super::policy::is_slug(name) {
            return Err(err("a name is lower-case letters, digits and dashes"));
        }
        rule.check().map_err(err)?;
        let place = match &rule.to {
            Target::Credential { name } => (rule.service.as_str(), name.as_str()),
            Target::File { path, reader } => {
                if section.accounts.contains_key(reader.name()) {
                    return Err(err("an AI's own account may not read the file"));
                }
                let lent = section.accounts.values().flat_map(|g| g.folders.keys());
                if lent.into_iter().any(|f| under(path, f)) {
                    return Err(err("the file is in a folder that may be lent to an AI"));
                }
                ("", path.as_str())
            }
        };
        if taken.insert(place, name).is_some() {
            return Err(err("another delivery already goes to the same place"));
        }
    }
    Ok(())
}

/// A file that decides what the service does, as the helper found it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceFile {
    /// Its real path.
    pub path: String,
    /// The uid of its owner.
    pub owner: u32,
    /// SHA-256 of its contents, in hex.
    pub sha256: String,
}

/// The service as the helper found it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceFact {
    /// The user it runs as.
    pub user: String,
    /// That user's uid.
    pub uid: u32,
    /// The groups it runs with.
    pub groups: BTreeSet<String>,
    /// The unit file and its drop-ins.
    pub unit: Vec<ServiceFile>,
    /// The programs it starts.
    pub programs: Vec<ServiceFile>,
    /// The TCP ports it listened on when it was looked at.
    pub ports: BTreeSet<u16>,
}

/// Exactly what a delivery does, written by the machine's helper and signed by the owner. The order of the fields is part
/// of the form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryDoc {
    /// [`DELIVERY_VERSION`].
    pub v: u32,
    /// This delivery.
    pub id: DeliveryId,
    /// The machine.
    pub host: HostId,
    /// 32 random bytes in hex, used once.
    pub nonce: String,
    /// The account of the AI that asked.
    pub account: String,
    /// Its uid.
    pub uid: u32,
    /// The identity it belongs to.
    pub identity: IdentityId,
    /// The serial of the policy that allowed it.
    pub serial: u64,
    /// The name of the rule.
    pub delivery: String,
    /// The rule itself: the key, the service and where the value goes.
    pub rule: DeliveryRule,
    /// The service, as the helper found it.
    pub service: ServiceFact,
    /// Whether the machine keeps the value encrypted with a key of its own.
    pub encrypted: bool,
    /// The X25519 public key, in hex, that the value is sealed to. The helper made it for this delivery alone.
    pub seal_to: String,
}

/// What the owner signs for several documents at once: the SHA-256 of each, in hex, sorted and with a space between.
///
/// Each machine looks for its own document's in there, so none learns what goes to the others.
#[must_use]
pub fn renewal_list<'a>(documents: impl IntoIterator<Item = &'a str>) -> String {
    let all: BTreeSet<String> = documents.into_iter().map(document_hash).collect();
    all.into_iter().collect::<Vec<_>>().join(" ")
}

/// Whether a list that the owner signed has this document in it. The list must be exactly what [`renewal_list`] writes.
#[must_use]
pub fn is_renewed(list: &str, document: &str) -> bool {
    let all: Vec<&str> = list.split(' ').collect();
    all.len() <= MAX_RENEWED
        && all.iter().all(|h| is_hex32(h))
        && all.is_sorted_by(|a, b| a < b)
        && all.contains(&document_hash(document).as_str())
}

fn document_hash(text: &str) -> String {
    use fmt::Write as _;
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(text.as_bytes()) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Something the approval card must say. The card shows them in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeliveryWarning {
    /// An AI that controls what the service does with its input can make it reveal the value. Always true.
    ServiceCanReveal,
    /// The service listens on a port.
    Listens,
    /// The service restarts when the value arrives.
    Restarts,
}

/// Why nothing is delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryError {
    /// The document is not in the exact form the helper writes.
    Form,
    /// The account isn't in the rules, belongs to another identity, or may not ask for this delivery.
    NotAllowed,
    /// The service runs as an AI's own account.
    OwnService,
    /// The document doesn't match the policy.
    Mismatch,
}

impl DeliveryError {
    /// A stable name for events and the API.
    #[must_use]
    pub const fn rule(&self) -> &'static str {
        match self {
            Self::Form => "bad_form",
            Self::NotAllowed => "delivery_not_allowed",
            Self::OwnService => "service_is_an_ai",
            Self::Mismatch => "policy_mismatch",
        }
    }
}

impl fmt::Display for DeliveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Form => "the request is not in the expected form",
            Self::NotAllowed => "this AI may not ask for that delivery",
            Self::OwnService => {
                "the service runs as an AI's own account, which could read the value"
            }
            Self::Mismatch => "the policy on this machine and in Keyholder differ",
        })
    }
}

impl std::error::Error for DeliveryError {}

impl DeliveryDoc {
    /// The exact text that is signed.
    #[must_use]
    pub fn text(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Reads a document. It must be byte for byte what [`DeliveryDoc::text`] writes.
    ///
    /// # Errors
    ///
    /// [`DeliveryError::Form`].
    pub fn parse(text: &str) -> Result<Self, DeliveryError> {
        if text.len() > MAX_DELIVERY_DOC_BYTES {
            return Err(DeliveryError::Form);
        }
        let d: Self = serde_json::from_str(text).map_err(|_| DeliveryError::Form)?;
        (d.v == DELIVERY_VERSION && d.text() == text)
            .then_some(d)
            .ok_or(DeliveryError::Form)
    }

    /// What the card must say.
    #[must_use]
    pub fn warnings(&self) -> BTreeSet<DeliveryWarning> {
        let mut out = BTreeSet::from([DeliveryWarning::ServiceCanReveal]);
        if !self.service.ports.is_empty() {
            out.insert(DeliveryWarning::Listens);
        }
        if self.rule.restart {
            out.insert(DeliveryWarning::Restarts);
        }
        out
    }

    /// Checks the document against a policy. The server does this before a person sees it, and the helper before it
    /// fetches the value.
    ///
    /// # Errors
    ///
    /// Returns why it is refused.
    pub fn check(&self, section: &Section) -> Result<(), DeliveryError> {
        let s = &self.service;
        let line = |t: &str| (1..=256).contains(&t.len()) && check_line(t).is_ok();
        let files = |f: &[ServiceFile]| {
            (1..=MAX_FACTS).contains(&f.len())
                && f.iter().all(|f| plain_path(&f.path) && is_hex32(&f.sha256))
        };
        if self.v != DELIVERY_VERSION
            || self.uid == 0
            || !is_hex32(&self.nonce)
            || !is_hex32(&self.seal_to)
            // The order of this point is 1, so anyone could open what is sealed to it.
            || self.seal_to.bytes().all(|b| b == b'0')
            || !line(&s.user)
            || s.groups.len() > MAX_FACTS
            || !s.groups.iter().all(|g| line(g))
            || s.ports.len() > MAX_FACTS
            || !files(&s.unit)
            || !files(&s.programs)
            || (self.encrypted && matches!(self.rule.to, Target::File { .. }))
        {
            return Err(DeliveryError::Form);
        }
        if self.host != section.host {
            return Err(DeliveryError::Mismatch);
        }
        section
            .accounts
            .get(&self.account)
            .filter(|g| g.identity == self.identity && g.deliveries.contains(&self.delivery))
            .ok_or(DeliveryError::NotAllowed)?;
        if section.deliveries.get(&self.delivery) != Some(&self.rule) {
            return Err(DeliveryError::Mismatch);
        }
        if s.uid == self.uid || section.accounts.contains_key(&s.user) {
            return Err(DeliveryError::OwnService);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::root::PolicyError;
    use serde_json::{Value, json};

    fn key(n: u8) -> KeyId {
        KeyId::from_parts(1, [n; 10]).unwrap()
    }

    #[test]
    fn one_signature_covers_only_the_documents_in_its_list() {
        let list = renewal_list(["b", "a", "b"]);
        assert_eq!(list, renewal_list(["a", "b"]));
        assert_eq!(list.len(), 129);
        assert!(is_renewed(&list, "a") && is_renewed(&list, "b") && !is_renewed(&list, "c"));
        let (first, second) = list.split_once(' ').unwrap();
        for wrong in [
            format!("{second} {first}"),
            format!("{first} {first}"),
            format!("{first}  {second}"),
            format!("{list} "),
            list.to_uppercase(),
            String::new(),
            first[..63].to_owned(),
        ] {
            assert!(
                !is_renewed(&wrong, "a") && !is_renewed(&wrong, "b"),
                "{wrong}"
            );
        }
        let texts: Vec<String> = (0..=MAX_RENEWED).map(|n| n.to_string()).collect();
        let list = |n: usize| renewal_list(texts[..n].iter().map(String::as_str));
        assert!(is_renewed(&list(MAX_RENEWED), "0"));
        assert!(!is_renewed(&list(MAX_RENEWED + 1), "0"));
    }

    fn credential() -> Value {
        json!({ "key": key(3), "key_name": "db-password", "service": "site.service",
            "to": { "as": "credential", "name": "db_password" }, "restart": true })
    }

    fn file(path: &str, reader: &Value) -> Value {
        let mut v = credential();
        v["to"] = json!({ "as": "file", "path": path, "reader": reader });
        v
    }

    fn with(at: &str, to: &Value) -> Value {
        let mut v = credential();
        *v.pointer_mut(at).unwrap() = to.clone();
        v
    }

    fn section(deliveries: &Value, may: &[&str]) -> Section {
        serde_json::from_value(json!({
            "host": HostId::from_parts(1, [1; 10]).unwrap(), "serial": 1,
            "accounts": { "agent": {
                "identity": IdentityId::from_parts(1, [2; 10]).unwrap(), "deliveries": may,
                "folders": { "/srv/site": { "write": true, "max_minutes": 60 } } } },
            "tasks": {}, "deliveries": deliveries,
        }))
        .unwrap()
    }

    fn one(rule: &Value) -> Section {
        section(&json!({ "site-db": rule }), &["site-db"])
    }

    fn doc() -> DeliveryDoc {
        let found = |path: &str| ServiceFile {
            path: path.into(),
            owner: 0,
            sha256: "ab".repeat(32),
        };
        DeliveryDoc {
            v: DELIVERY_VERSION,
            id: DeliveryId::from_parts(1, [4; 10]).unwrap(),
            host: HostId::from_parts(1, [1; 10]).unwrap(),
            nonce: "cd".repeat(32),
            account: "agent".into(),
            uid: 1001,
            identity: IdentityId::from_parts(1, [2; 10]).unwrap(),
            serial: 1,
            delivery: "site-db".into(),
            rule: serde_json::from_value(credential()).unwrap(),
            service: ServiceFact {
                user: "www-data".into(),
                uid: 33,
                groups: ["www-data".to_owned()].into(),
                unit: vec![found("/etc/systemd/system/site.service")],
                programs: vec![found("/usr/bin/site")],
                ports: [8080].into(),
            },
            encrypted: true,
            seal_to: "ef".repeat(32),
        }
    }

    #[test]
    fn a_rule_is_checked() {
        for ok in [
            credential(),
            with("/service", &json!("site@blue.service")),
            file("/etc/site/db-password", &json!({ "group": "www-data" })),
            file("/var/lib/site/secret", &json!({ "user": "site" })),
            file("/opt/site/secret", &json!({ "user": "site" })),
            // Next to the lent folder, not in it.
            file("/srv/site-secret/db", &json!({ "user": "site" })),
        ] {
            let s = one(&ok);
            assert_eq!(s.check(), Ok(()), "{ok}");
            assert_eq!(Section::parse(&s.text()), Ok(s));
        }
        let user = json!({ "user": "site" });
        for no in [
            with("/service", &json!("site")),
            with("/service", &json!("site.socket")),
            with("/service", &json!(".service")),
            with("/service", &json!("site@.service")),
            with("/service", &json!("../site.service")),
            with("/service", &json!("-H.service")),
            with("/service", &json!("a b.service")),
            with("/service", &json!("sshd.service")),
            with("/service", &json!("user@1000.service")),
            with("/service", &json!("systemd-logind.service")),
            with("/service", &json!("kh-hostd.service")),
            with("/service", &json!("kh-hostd-net.service")),
            with("/to/name", &json!("")),
            with("/to/name", &json!("..")),
            with("/to/name", &json!("a/b")),
            with("/to/name", &json!("a:b")),
            with("/to/name", &json!("a\nb")),
            with("/key_name", &json!("")),
            with("/key_name", &json!("db\u{202e}password")),
            file("etc/site/x", &user),
            file("/etc/site/../passwd", &user),
            file("/secret", &user),
            file("/etc/passwd", &user),
            file("/etc/ld.so.preload", &user),
            file("/etc/ld.so.conf.d/x.conf", &user),
            file("/etc/cron.d/x", &user),
            file("/etc/sudoers.d/x", &user),
            file("/etc/systemd/system/site.service", &user),
            file("/etc/keyholder/credstore/x", &user),
            file("/usr/lib/x", &user),
            file("/lib64/x", &user),
            file("/proc/1/mem", &user),
            file("/tmp/x", &user),
            file("/home/sam/.ssh/authorized_keys", &user),
            file("/srv/site/secret", &user),
            file("/etc/site/x", &json!({ "user": "root" })),
            file("/etc/site/x", &json!({ "group": "" })),
            file("/etc/site/x", &json!({ "user": "agent" })),
            file("/etc/site/x", &json!({ "group": "agent" })),
        ] {
            assert!(
                matches!(one(&no).check(), Err(PolicyError::Delivery { .. })),
                "{no}"
            );
        }
        let named = section(&json!({ "Site DB": credential() }), &[]);
        assert!(matches!(named.check(), Err(PolicyError::Delivery { .. })));
        let missing = section(&json!({}), &["site-db"]);
        assert_eq!(missing.check(), Err(PolicyError::Entry("agent".into())));
    }

    #[test]
    fn two_deliveries_never_go_to_one_place() {
        let both = |a: &Value, b: &Value| section(&json!({ "a": a, "b": b }), &[]).check();
        let user = json!({ "user": "site" });
        assert!(both(&credential(), &credential()).is_err());
        assert!(both(&file("/etc/site/x", &user), &file("/etc/site/x", &user)).is_err());
        assert_eq!(
            both(&credential(), &with("/service", &json!("other.service"))),
            Ok(())
        );
        assert_eq!(
            both(&credential(), &with("/to/name", &json!("other"))),
            Ok(())
        );
        assert_eq!(both(&credential(), &file("/etc/site/x", &user)), Ok(()));
    }

    #[test]
    fn only_what_takes_a_delivery_away_applies_at_once() {
        let old = one(&credential());
        // No restart, nobody who may ask, and no rule at all.
        let gone = section(&json!({}), &[]);
        for new in [
            one(&with("/restart", &json!(false))),
            section(&json!({ "site-db": credential() }), &[]),
            gone.clone(),
        ] {
            assert_eq!(old.in_force(&new), new);
        }
        // Every other change waits for the console, and the old rule stands meanwhile.
        for new in [
            with("/key", &json!(key(9))),
            with("/key_name", &json!("other")),
            with("/service", &json!("other.service")),
            with("/to/name", &json!("other")),
            file("/etc/site/x", &json!({ "group": "www-data" })),
        ] {
            assert_eq!(old.in_force(&one(&new)), old, "{new}");
        }
        assert_eq!(gone.in_force(&old), gone);
        let quiet = one(&with("/restart", &json!(false)));
        assert_eq!(quiet.in_force(&old), quiet);
        let nobody = section(&json!({ "site-db": credential() }), &[]);
        assert_eq!(nobody.in_force(&old), nobody);
        // Taking a rule away takes it from the accounts too, so that what is in force is valid itself.
        assert_eq!(old.in_force(&gone).check(), Ok(()));
        let left_named = section(&json!({}), &["site-db"]);
        assert_eq!(old.in_force(&left_named).check(), Ok(()));
    }

    #[test]
    fn a_policy_without_deliveries_reads_as_before() {
        assert!(!section(&json!({}), &[]).text().contains("deliver"));
    }

    #[test]
    fn the_console_shows_every_part_of_a_new_delivery() {
        let lines = section(&json!({}), &[])
            .difference(&one(&credential()))
            .join("\n");
        for part in [
            &format!("+ deliveries.site-db.key = \"{}\"", key(3)),
            "+ deliveries.site-db.key_name = \"db-password\"",
            "+ deliveries.site-db.service = \"site.service\"",
            "+ deliveries.site-db.to.as = \"credential\"",
            "+ deliveries.site-db.restart = true",
            "+ accounts.agent.deliveries = [\"site-db\"]",
        ] {
            assert!(lines.contains(part), "{part}\n{lines}");
        }
    }

    #[test]
    fn a_document_is_checked_whole() {
        let s = one(&credential());
        assert_eq!(doc().check(&s), Ok(()));
        assert_eq!(DeliveryDoc::parse(&doc().text()), Ok(doc()));
        assert_eq!(
            DeliveryDoc::parse(&format!("{} ", doc().text())),
            Err(DeliveryError::Form)
        );
        let bad = |change: fn(&mut DeliveryDoc)| {
            let mut d = doc();
            change(&mut d);
            d.check(&s).unwrap_err().rule()
        };
        assert_eq!(bad(|d| d.v = 2), "bad_form");
        assert_eq!(bad(|d| d.uid = 0), "bad_form");
        assert_eq!(bad(|d| d.nonce = "ab".into()), "bad_form");
        assert_eq!(bad(|d| d.seal_to = "ab".into()), "bad_form");
        assert_eq!(bad(|d| d.seal_to = "0".repeat(64)), "bad_form");
        assert_eq!(bad(|d| d.service.unit.clear()), "bad_form");
        assert_eq!(bad(|d| d.service.programs.clear()), "bad_form");
        assert_eq!(bad(|d| d.service.programs[0].sha256.clear()), "bad_form");
        assert_eq!(
            bad(|d| d.service.unit[0].path = "/etc/../x".into()),
            "bad_form"
        );
        assert_eq!(bad(|d| d.service.user = "a\nb".into()), "bad_form");
        assert_eq!(
            bad(|d| d.host = HostId::from_parts(1, [9; 10]).unwrap()),
            "policy_mismatch"
        );
        assert_eq!(bad(|d| d.rule.key = key(9)), "policy_mismatch");
        assert_eq!(bad(|d| d.rule.restart = false), "policy_mismatch");
        assert_eq!(
            bad(|d| d.rule.service = "other.service".into()),
            "policy_mismatch"
        );
        assert_eq!(bad(|d| d.account = "other".into()), "delivery_not_allowed");
        assert_eq!(bad(|d| d.delivery = "other".into()), "delivery_not_allowed");
        assert_eq!(
            bad(|d| d.identity = IdentityId::from_parts(1, [9; 10]).unwrap()),
            "delivery_not_allowed"
        );
        assert_eq!(bad(|d| d.service.uid = d.uid), "service_is_an_ai");
        assert_eq!(bad(|d| d.service.user = "agent".into()), "service_is_an_ai");
        let unlisted = section(&json!({ "site-db": credential() }), &[]);
        assert_eq!(doc().check(&unlisted), Err(DeliveryError::NotAllowed));

        let rule = file("/etc/site/x", &json!({ "user": "site" }));
        let mut d = doc();
        d.rule = serde_json::from_value(rule.clone()).unwrap();
        assert_eq!(
            d.check(&one(&rule)),
            Err(DeliveryError::Form),
            "only a credential is encrypted"
        );
        d.encrypted = false;
        assert_eq!(d.check(&one(&rule)), Ok(()));
    }

    #[test]
    fn the_card_always_says_that_the_service_can_reveal_the_value() {
        use DeliveryWarning::{Listens, Restarts, ServiceCanReveal};
        let mut d = doc();
        assert_eq!(
            Vec::from_iter(d.warnings()),
            [ServiceCanReveal, Listens, Restarts]
        );
        d.service.ports.clear();
        d.rule.restart = false;
        assert_eq!(Vec::from_iter(d.warnings()), [ServiceCanReveal]);
    }
}
