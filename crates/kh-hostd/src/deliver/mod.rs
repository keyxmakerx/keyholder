//! Delivering a key's value to a service (decision 0007): what the machine itself has to say first.
//!
//! Nothing here writes anything. A delivery is refused when an AI could reach the value anyway, and when that can't be
//! told.

pub mod keeper;
mod place;
mod shared;
pub mod unit;

use crate::account::{self, gid_of, group_names, tool, uid_of};
use crate::folders::holders::Uids;
use crate::folders::survey::{Refusal, check_file_system};
use crate::paths::{Who, could_change};
use crate::procs;
use crate::trust::Trust;
use kh_core::root::Section;
use kh_core::root::delivery::{DeliveryRule, Reader, ServiceFact, Target};
use rustix::fs::{Mode, OFlags};
use shared::Alone;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use unit::Unit;

/// Where the values of credentials are kept.
pub const CREDSTORE: &str = "/etc/keyholder/credstore";
/// The first systemd that hands a service credentials.
const PLAIN_SINCE: u32 = 247;
/// The first one that keeps them encrypted.
const ENCRYPTED_SINCE: u32 = 250;

/// An account of an AI on this machine.
#[derive(Debug, Clone)]
pub struct Ai {
    /// Its name.
    pub account: String,
    /// What file permissions go by.
    pub who: Who,
    /// Its uid and those it may use in containers.
    pub uids: Uids,
}

impl Ai {
    /// Looks an account up. `None` if this machine has none of that name.
    ///
    /// # Errors
    ///
    /// It can't be determined.
    pub fn of(account: &str) -> Result<Option<Self>, Refusal> {
        let no = |e: &dyn std::fmt::Display| unclear(format!("the account {account}: {e}"));
        let Some(uid) = uid_of(account).map_err(|e| no(&e))? else {
            return Ok(None);
        };
        Ok(Some(Self {
            account: account.to_owned(),
            who: Who {
                uid,
                gids: account::gids(account).map_err(|e| no(&e))?,
            },
            uids: Uids::of(account, uid).map_err(|e| no(&e))?,
        }))
    }
}

/// The accounts of every AI that these rules name or that was added here.
///
/// # Errors
///
/// One can't be looked up.
pub fn every_ai(t: &Trust, section: &Section) -> Result<Vec<Ai>, Refusal> {
    let names: BTreeSet<&String> = section.accounts.keys().chain(t.accounts().keys()).collect();
    let mut all = Vec::new();
    for a in names {
        all.extend(Ai::of(a)?);
    }
    Ok(all)
}

/// What can't be told is refused.
fn unclear(what: impl std::fmt::Display) -> Refusal {
    Refusal::new("cannot_look", format!("it can't be checked: {what}"))
}

/// Whether one of `ais` could change `path` or the way to it. `what` says what the path is for.
fn check_path(ais: &[Ai], path: &str, what: &str) -> Result<(), Refusal> {
    for ai in ais {
        match could_change(&ai.who, path) {
            Ok(None) => {}
            Ok(Some(hit)) => return Err(changeable(ai, &hit, what)),
            Err(e) => return Err(unclear(format!("{path}: {e}"))),
        }
    }
    Ok(())
}

fn changeable(ai: &Ai, hit: &Path, what: &str) -> Refusal {
    Refusal::new(
        "ai_could_change",
        format!("{} could change {}, {what}", ai.account, hit.display()),
    )
}

/// Refuses groups that an AI's account is in as well. `what` says whose they are.
fn check_groups(ais: &[Ai], gids: &[u32], what: &str) -> Result<(), Refusal> {
    for ai in ais {
        if let Some(g) = gids.iter().find(|g| ai.who.gids.contains(g)) {
            let name = group_names(&[*g]).map_err(unclear)?.join(", ");
            return Err(Refusal::new(
                "group_of_an_ai",
                format!("{what} the group {name}, and {} is in it too", ai.account),
            ));
        }
    }
    Ok(())
}

/// Who may read a delivered file, by number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReaderId {
    /// This uid.
    User(u32),
    /// This gid.
    Group(u32),
}

/// Looks up who may read a delivered file. It can't be an AI's account, or a group that one is in. The same goes for the
/// groups of a user. This is asked when the rule is accepted at the console, and again before each write.
///
/// # Errors
///
/// Returns why nobody may read the file.
pub fn check_reader(reader: &Reader, ais: &[Ai]) -> Result<ReaderId, Refusal> {
    let gone = |what: &str| {
        Refusal::new(
            "no_such_reader",
            format!("there is no {what} {} on this machine", reader.name()),
        )
    };
    let root = || Refusal::new("reader_is_root", format!("{} is root", reader.name()));
    match reader {
        Reader::User(name) => {
            let uid = uid_of(name)
                .map_err(unclear)?
                .ok_or_else(|| gone("account"))?;
            if uid == 0 {
                return Err(root());
            }
            if let Some(ai) = ais.iter().find(|ai| ai.uids.has(uid)) {
                return Err(Refusal::new(
                    "reader_is_an_ai",
                    format!(
                        "the file would be readable by {}, an AI's account",
                        ai.account
                    ),
                ));
            }
            let gids = account::gids(name).map_err(unclear)?;
            check_groups(ais, &gids, &format!("the account {name} is in"))?;
            Ok(ReaderId::User(uid))
        }
        Reader::Group(name) => {
            let gid = gid_of(name)
                .map_err(unclear)?
                .ok_or_else(|| gone("group"))?;
            if gid == 0 {
                return Err(root());
            }
            check_groups(ais, &[gid], "the file would be readable by")?;
            Ok(ReaderId::Group(gid))
        }
    }
}

/// Where a delivery stands on this machine, apart from its rule.
#[derive(Debug, Clone, Copy, Default)]
pub struct Around<'a> {
    /// The accounts of every AI here.
    pub ais: &'a [Ai],
    /// The folders that are lent now.
    pub lent: &'a [String],
    /// The files that the helper wrote itself.
    pub ours: &'a [String],
}

/// What was found for one delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The service, for the document that the owner signs.
    pub service: ServiceFact,
    /// Whether the value can be kept encrypted.
    pub encrypted: bool,
    /// Who may read the file, if it goes to one.
    pub reader: Option<ReaderId>,
}

/// The machine's service manager.
#[derive(Debug, Clone)]
pub struct Systemd {
    /// The program that is asked.
    pub systemctl: PathBuf,
    /// The program that is asked for what `systemctl` can't print.
    pub busctl: PathBuf,
    /// The program that encrypts values, if it is there. It counts only if systemd is new enough.
    pub creds: Option<PathBuf>,
    /// Where the helper puts a drop-in.
    pub dropins: PathBuf,
    /// Where units lie.
    pub units: Vec<PathBuf>,
    /// Where cgroups lie.
    pub cgroups: PathBuf,
    /// Where credentials are kept.
    pub credstore: PathBuf,
}

/// There is nothing to deliver to.
pub(crate) fn no_systemd() -> Refusal {
    Refusal::new(
        "no_systemd",
        "this machine has no systemd, so nothing can be delivered to a service",
    )
}

impl Systemd {
    /// This machine's own.
    ///
    /// # Errors
    ///
    /// It has none.
    pub fn installed() -> Result<Self, Refusal> {
        Ok(Self {
            systemctl: tool("systemctl").map_err(unclear)?.ok_or_else(no_systemd)?,
            busctl: tool("busctl").map_err(unclear)?.ok_or_else(no_systemd)?,
            creds: tool("systemd-creds").map_err(unclear)?,
            dropins: PathBuf::from("/etc/systemd/system"),
            units: unit::places(),
            cgroups: procs::cgroups().map_err(unclear)?,
            credstore: PathBuf::from(CREDSTORE),
        })
    }

    /// Looks whether a value may be delivered by the rule of this name now, and at the service it goes to. It is asked when the
    /// request is made, right before the value is written, and again and again while the delivery stands.
    ///
    /// # Errors
    ///
    /// Returns why not.
    pub fn look(&self, name: &str, rule: &DeliveryRule, a: Around<'_>) -> Result<Found, Refusal> {
        let version = self.version()?;
        if matches!(rule.to, Target::Credential { .. }) && version < PLAIN_SINCE {
            return Err(Refusal::new(
                "systemd_too_old",
                format!(
                    "this machine has systemd {version}, and credentials need {PLAIN_SINCE} or newer: the rule can name \
                     a file instead"
                ),
            ));
        }
        let unit = Unit::show(self, &rule.service, version)?;
        let who = unit.runs_as(a.ais)?;
        let live = unit.running(&self.cgroups, a.ais)?;
        let (files, programs) = unit.check_files(&self.units, a.ais)?;
        let (encrypted, reader) = match &rule.to {
            Target::Credential { name: as_name } => {
                let kept = self.credstore.join(name);
                let kept = kept
                    .to_str()
                    .ok_or_else(|| unclear("the credential store"))?;
                check_path(a.ais, kept, "where the value is kept")?;
                unit.check_credential(as_name, kept)?;
                (self.creds.is_some() && version >= ENCRYPTED_SINCE, None)
            }
            Target::File { path, reader } => {
                let id = check_reader(reader, a.ais)?;
                // A service that starts as root can read any file, and often hands its work to another user.
                let reads = who.uid == 0
                    || match id {
                        ReaderId::User(u) => u == who.uid,
                        ReaderId::Group(g) => who.gids.contains(&g),
                    };
                if !reads {
                    return Err(Refusal::new(
                        "reader_is_not_the_service",
                        format!(
                            "{} runs as {}, which couldn't read a file for {}",
                            rule.service,
                            who.user,
                            reader.name()
                        ),
                    ));
                }
                check_target(path, a)?;
                (false, Some(id))
            }
        };
        // A credential is for the service's user, whatever its groups are.
        let (reads, reads_name) = match (&rule.to, reader) {
            (Target::File { reader, .. }, Some(id)) => (id, reader.name()),
            _ => (ReaderId::User(who.uid), who.user.as_str()),
        };
        let alone = Alone {
            service: &rule.service,
            group: unit.group(),
            reader: reads,
            name: reads_name,
        };
        alone.check(self, &self.cgroups)?;
        let mut ports = live.ports;
        ports.extend(unit.socket_ports(self)?);
        Ok(Found {
            service: ServiceFact {
                groups: group_names(&who.gids)
                    .map_err(unclear)?
                    .into_iter()
                    .collect(),
                user: who.user,
                uid: who.uid,
                unit: files,
                programs,
                ports,
            },
            encrypted,
            reader,
        })
    }

    /// Everything that `systemctl show` prints for these properties, by name. One name can have several lines.
    fn show(&self, unit: &str, wanted: &[&str]) -> Result<BTreeMap<String, Vec<String>>, Refusal> {
        let wanted = format!("--property={}", wanted.join(","));
        let args = ["show", "--system", "--no-pager", &wanted, "--", unit];
        let has = unit::parse(&self.run(&self.systemctl, &args)?);
        // What it says of a property that it knows but has no words for.
        if let Some((name, _)) = has
            .iter()
            .find(|(_, v)| v.iter().any(|v| v == "[unprintable]"))
        {
            return Err(unclear(format!("systemctl can't print {name} of {unit}")));
        }
        Ok(has)
    }

    /// The credentials that a unit gets from elsewhere, as name and source. `systemctl show` can't print them.
    fn credentials(&self, unit: &str, version: u32) -> Result<Vec<(String, String)>, Refusal> {
        let known = [
            ("LoadCredential", PLAIN_SINCE),
            ("LoadCredentialEncrypted", ENCRYPTED_SINCE),
        ];
        let names = known.iter().filter(|k| k.1 <= version).map(|k| k.0);
        let object = unit::object(unit);
        let mut all = Vec::new();
        for name in names {
            let args = [
                "--system",
                "--json=short",
                "get-property",
                "org.freedesktop.systemd1",
                &object,
                "org.freedesktop.systemd1.Service",
                name,
            ];
            let text = self.run(&self.busctl, &args)?;
            all.extend(unit::pairs(&text).ok_or_else(|| unclear(format!("{name} of {unit}")))?);
        }
        Ok(all)
    }

    fn version(&self) -> Result<u32, Refusal> {
        let text = self.run(&self.systemctl, &["--version"])?;
        text.split_whitespace()
            .nth(1)
            .and_then(|v| v.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok())
            .ok_or_else(|| unclear("systemctl didn't say which version it is"))
    }

    fn run(&self, program: &Path, args: &[&str]) -> Result<String, Refusal> {
        let name = program.file_name().unwrap_or_default().display();
        let out = account::ask(program, args).map_err(|e| unclear(format!("{name}: {e}")))?;
        // Cut off at the most that is read, so the end could be missing.
        if !out.status.success() || out.stdout.len() >= account::MOST_READ {
            let said = String::from_utf8_lossy(&out.stderr);
            let said = said.lines().next().unwrap_or("it gave no clear answer");
            return Err(unclear(format!("{name}: {}", said.escape_default())));
        }
        String::from_utf8(out.stdout)
            .map_err(|_| unclear(format!("{name} printed something that isn't text")))
    }
}

/// Looks at the file that a value goes to.
fn check_target(path: &str, a: Around<'_>) -> Result<(), Refusal> {
    let dir = Path::new(path).parent().unwrap_or(Path::new("/"));
    let shown = dir.display();
    if !dir.is_dir() {
        return Err(Refusal::new(
            "no_folder",
            format!("the folder {shown} isn't there, and the helper doesn't make it"),
        ));
    }
    if dir
        .canonicalize()
        .map_err(|e| unclear(format!("{shown}: {e}")))?
        != dir
    {
        return Err(Refusal::new(
            "goes_through_a_link",
            format!("the path to {path} goes through a link: name the real place in the rule"),
        ));
    }
    if a.lent.iter().any(|f| dir.starts_with(f)) {
        return Err(Refusal::new(
            "in_a_lent_folder",
            format!("{path} is in a folder that is lent to an AI now"),
        ));
    }
    check_path(a.ais, path, "where the value goes")?;
    let fd = rustix::fs::open(
        dir,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| unclear(format!("{shown}: {}", io::Error::from(e))))?;
    check_file_system(&fd)?;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(unclear(format!("{path}: {e}"))),
        // With another name it isn't the file alone any more, and the value would outlive this one.
        Ok(m) if m.is_file() && m.nlink() == 1 && a.ours.iter().any(|o| o == path) => Ok(()),
        Ok(_) => Err(Refusal::new(
            "file_exists",
            format!("{path} is there already and isn't the helper's own: move it away first"),
        )),
    }
}
