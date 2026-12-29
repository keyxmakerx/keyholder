//! What the owner does at the machine, as root: add it, add accounts, and accept what Keyholder can't widen alone.
//!
//! Everything shown here may come from Keyholder, so nothing is printed that could hide or move other text.

use crate::account;
use crate::beside::{self, Ais, Depth, Sign, Whose};
use crate::daemon::Place;
use crate::deliver::{self, Ai, Around, check_reader, every_ai, no_systemd};
use crate::folders::holders::Uids;
use crate::folders::survey::Refusal;
use crate::folders::walk::{Pin, Seen, open_real};
use crate::folders::{check_kernel, check_ranges};
use crate::netproc::Source;
use crate::paths::could_read;
use crate::program::{hash, hex};
use crate::recording::changes::{Limits, changes};
use crate::recording::{self, AUDITD_LOG};
use crate::records;
use crate::run::Runner;
use crate::service::{Net, refresh};
use crate::ssh;
use crate::ssh::server::Server;
use crate::trust::{Trust, plain_https};
use crate::wire::{Call, Connect, Reply};
use kh_core::activity::NO_TEXT;
use kh_core::id::{DeliveryId, FolderLoanId};
use kh_core::root::Section;
use kh_core::root::delivery::{DeliveryRule, Reader, Target};
use kh_core::root::policy::Grant;
use kh_core::root::shown::shown;
use kh_proof::enrol::{Answer, Code, MAX_ANSWER_BYTES};
use rustix::fs::{Mode, OFlags};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead, Read as _, Write};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Why a command stopped, in words for the owner.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Stopped(String);

impl From<io::Error> for Stopped {
    fn from(e: io::Error) -> Self {
        Self(e.to_string())
    }
}

impl From<ssh::Trouble> for Stopped {
    fn from(e: ssh::Trouble) -> Self {
        Self(e.to_string())
    }
}

type Done = Result<(), Stopped>;

fn stop<T>(why: impl Into<String>) -> Result<T, Stopped> {
    Err(Stopped(why.into()))
}

/// How long to wait for the service to end loans.
const END_TIME: Duration = Duration::from_secs(120);

/// The folders on the owner's list, as they are on this machine now.
struct Look {
    pins: BTreeMap<String, Pin>,
    /// What the owner should see of them.
    lines: Vec<String>,
    /// Whether one that is there isn't the one that was accepted.
    changed: bool,
}

fn look_at_folders(t: &Trust, section: &Section) -> io::Result<Look> {
    let known = t.pinned_folders();
    let mut look = Look {
        pins: BTreeMap::new(),
        lines: Vec::new(),
        changed: false,
    };
    let all: BTreeSet<&String> = section
        .accounts
        .values()
        .flat_map(|g| g.folders.keys())
        .collect();
    for path in all {
        let Ok(fd) = open_real(path) else {
            let why =
                "isn't a folder on this machine, or its path goes through a link: it can't be lent";
            look.lines.push(format!("{} {why}", shown(path)));
            continue;
        };
        let now = Pin::of(&fd)?;
        let owner = account::name_of(Seen::of(&fd)?.uid).map_err(io::Error::other)?;
        let news = match known.get(path) {
            Some(old) if old.is(&now) => "",
            Some(_) => ". It is ANOTHER folder than the one you accepted before",
            None => ". It is new",
        };
        look.changed |= !news.is_empty();
        look.lines.push(format!(
            "{} belongs to {}{news}",
            shown(path),
            shown(&owner)
        ));
        look.pins.insert(path.clone(), now);
    }
    Ok(look)
}

/// Looks whether each delivery of these rules could be made on this machine now. Returns why not, by name.
fn look_at_deliveries(place: &Place, ais: &[Ai], section: &Section) -> Vec<(String, Refusal)> {
    let lent = || -> io::Result<Vec<String>> {
        let folders = place.folders();
        let all = folders.all()?;
        all.into_iter()
            .map(|id| Ok(folders.load(id)?.loan.doc.path))
            .collect()
    };
    let lent = lent().map_err(|e| Refusal::new("cannot_look", format!("the lent folders: {e}")));
    let look = |name: &str, rule: &DeliveryRule| {
        let systemd = place.systemd.as_ref().ok_or_else(no_systemd)?;
        let ours = deliver::keeper::ours(&place.deliveries(), systemd, name)
            .map_err(|e| Refusal::new("cannot_look", format!("the deliveries: {e}")))?;
        let a = Around {
            ais,
            lent: &lent.clone()?,
            ours: &ours,
        };
        systemd.look(name, rule, a)
    };
    let all = section.deliveries.iter();
    all.filter_map(|(name, rule)| Some((name.clone(), look(name, rule).err()?)))
        .collect()
}

/// The owner at the machine.
pub struct Console<'a> {
    /// What they type.
    pub from: &'a mut dyn BufRead,
    /// What they see.
    pub to: &'a mut dyn Write,
}

impl std::fmt::Debug for Console<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Console")
    }
}

impl Console<'_> {
    fn say(&mut self, line: impl AsRef<str>) -> io::Result<()> {
        writeln!(self.to, "{}", line.as_ref())
    }

    fn ask(&mut self, question: &str) -> io::Result<String> {
        write!(self.to, "{question} ")?;
        self.to.flush()?;
        let mut line = String::new();
        (&mut *self.from).take(1024).read_line(&mut line)?;
        Ok(line.trim().to_owned())
    }

    /// Only the whole word counts.
    fn yes(&mut self, question: &str) -> io::Result<bool> {
        Ok(self.ask(&format!("{question} Type yes to go on:"))? == "yes")
    }

    /// Adds this machine to the Keyholder at `origin`. `ca` is a file with the CA certificate, for one that neither
    /// this machine nor Mozilla lists.
    ///
    /// # Errors
    ///
    /// The machine isn't added.
    pub fn enrol(&mut self, place: &Place, origin: &str, ca: Option<&Path>) -> Done {
        can_run()?;
        place.records()?;
        let origin = origin.trim_end_matches('/');
        if place.trust().exists()? {
            self.say("This machine was added before. Adding it again forgets its accounts and its policy.")?;
            if !self.yes("Go on?")? {
                return stop("nothing was changed");
            }
        }
        let other_vault = self.look_beside(place)?;
        let ca = find_keyholder(place, origin, ca)?;
        let connect = Connect {
            origin: origin.to_owned(),
            ca: vec![ca],
            token: String::new(),
        };
        let net = place.net_to(Source::Given(connect.clone()));
        let typed = self.ask("The code that Keyholder shows for this machine:")?;
        let Some(code) = Code::parse(&typed) else {
            return stop("that isn't a code: it has 16 letters and digits");
        };
        let random: [u8; 32] = crate::service::random()?;
        let (answer, proof) = match net.call(Call::Enrol {
            random: hex(&random),
            proof: hex(&code.hello(&random)),
        }) {
            Reply::Enrolled { answer, proof } => (answer, proof),
            Reply::No { code } if code == "unauthorized" => {
                return stop(
                    "Keyholder doesn't take this code. It may be mistyped, used or too old.",
                );
            }
            Reply::No { code } if code == "rate_limited" => {
                return stop("there were too many tries; wait a minute");
            }
            _ => return stop("Keyholder gave no answer that makes sense"),
        };
        let not_keyholder =
            || Stopped("the answer isn't from the Keyholder that showed this code".to_owned());
        if answer.len() > MAX_ANSWER_BYTES
            || !unhex(&proof).is_some_and(|p| code.check_answer(&random, &answer, &p))
        {
            return Err(not_keyholder());
        }
        let answer: Answer = serde_json::from_str(&answer).map_err(|_| not_keyholder())?;
        if answer.origin != origin {
            return stop(format!(
                "this Keyholder is set up as {}, so add it by that address",
                shown(&answer.origin)
            ));
        }
        let server = unhex(&answer.server_random)
            .and_then(|r| r.try_into().ok())
            .ok_or_else(not_keyholder)?;
        let token = code.host_token(&random, &server).to_string();
        let name = shown(&answer.name);
        let mut trust = Trust::new(answer).map_err(|e| Stopped(e.to_string()))?;
        if other_vault {
            trust.accept_other_vault();
        }

        self.say(format!("\nKeyholder added this machine as {name}."))?;
        self.say("Compare these with Keyholder's page, and with a machine you added earlier:\n")?;
        for k in trust.keys() {
            self.say(format!(
                "  passkey {}\n    {}",
                shown(&k.nickname),
                k.fingerprint()
            ))?;
        }
        self.show_ca(&connect.ca)?;
        if !self.yes("\nAre they all the same?")? {
            return stop(format!(
                "nothing was kept here. Remove {name} on Keyholder's machines page."
            ));
        }
        records::replace(
            &place.connect(),
            &serde_json::to_vec(&Connect { token, ..connect }).map_err(io::Error::from)?,
        )?;
        place.trust().create(&trust)?;
        self.say("\nDone. Next, add the AI's own account: kh-hostd account add <name>")?;
        Ok(())
    }

    /// Stops if Keyholder is on this machine. Asks about a vault, and returns whether the owner said that one here isn't
    /// Keyholder's.
    fn look_beside(&mut self, place: &Place) -> Result<bool, Stopped> {
        // No account has been added, so there is none to leave out.
        let signs = signs(place, &BTreeMap::new())?;
        if signs.iter().any(|s| s.of == Whose::Keyholder) {
            return stop(beside::line(&signs));
        }
        if signs.is_empty() {
            return Ok(false);
        }
        self.ask_about_vault(&signs)?;
        Ok(true)
    }

    fn ask_about_vault(&mut self, signs: &[Sign]) -> Done {
        self.say("A vault is on this machine:\n")?;
        for s in signs {
            self.say(format!("  {s}"))?;
        }
        self.say(
            "\nRoot here is root over it. If it is the vault that Keyholder keeps its keys in, the AI must use another \
             machine. After a yes, no vault on this machine is looked for any more.",
        )?;
        if !self.yes("Is it another vault, which Keyholder doesn't use?")? {
            return stop("nothing was changed");
        }
        Ok(())
    }

    /// Notes that the vault on this machine isn't Keyholder's.
    ///
    /// # Errors
    ///
    /// The owner doesn't say so, or there is none.
    pub fn trust_other_vault(&mut self, place: &Place) -> Done {
        added(place)?;
        let accounts = place.trust().with(|t| t.accounts().clone())?;
        let mut signs = signs(place, &accounts)?;
        signs.retain(|s| s.of == Whose::Vault);
        if signs.is_empty() {
            self.say("No vault was found on this machine. Nothing was changed.")?;
            return Ok(());
        }
        self.ask_about_vault(&signs)?;
        place.trust().with(Trust::accept_other_vault)?;
        self.say("Done. The service sees it within a minute.")?;
        Ok(())
    }

    /// Shows what of Keyholder or a vault is on this machine. Returns whether that is as it should be.
    fn doctor_beside(&mut self, place: &Place, t: &Trust) -> Result<bool, Stopped> {
        let looked = Ais::of(t.accounts()).and_then(|ais| place.beside.look(&ais, Depth::All));
        let mut signs = match looked {
            Ok(s) => s,
            Err(e) => {
                self.say(format!(
                    "PROBLEM  whether Keyholder or its vault is on this machine can't be told, so nothing may start \
                     here: {e}"
                ))?;
                return Ok(false);
            }
        };
        if let Reply::Here { here: true } = place.net().call(Call::Here)
            && !place.beside.is_allowed()
        {
            signs.push(beside::address());
        }
        let (known, bad): (Vec<Sign>, Vec<Sign>) = signs
            .into_iter()
            .partition(|s| s.of == Whose::Vault && t.other_vault());
        for s in &bad {
            self.say(format!("PROBLEM  {s}"))?;
        }
        if bad.is_empty() {
            self.say("ok       no sign of Keyholder or its vault on this machine")?;
        } else {
            self.say(format!("         {}", beside::advice(&bad)))?;
        }
        if t.other_vault() {
            self.say(
                "note     you said that the vault on this machine isn't Keyholder's, so none is looked for. To take that \
                 back, add this machine again",
            )?;
        }
        for s in &known {
            self.say(format!("note     {s}"))?;
        }
        Ok(bad.is_empty())
    }

    fn show_ca(&mut self, ca: &[String]) -> io::Result<()> {
        for c in ca {
            self.say(format!(
                "  certificate authority\n    {}",
                ca_fingerprint(c)
            ))?;
        }
        Ok(())
    }

    /// Pins another CA, after Keyholder's certificate moved to one.
    ///
    /// # Errors
    ///
    /// The old one stays.
    pub fn trust_ca(&mut self, place: &Place, file: Option<&Path>) -> Done {
        added(place)?;
        let old = records::open(&place.connect(), OFlags::RDONLY)?;
        let mut connect: Connect = serde_json::from_reader(old).map_err(io::Error::from)?;
        let ca = find_keyholder(place, &connect.origin, file)?;
        if connect.ca == [ca.clone()] {
            self.say("Keyholder's certificate still comes from the same authority.")?;
            return Ok(());
        }
        self.say("Trusted now:")?;
        self.show_ca(&connect.ca)?;
        self.say("Keyholder's certificate comes from:")?;
        connect.ca = vec![ca];
        self.show_ca(&connect.ca)?;
        if !self.yes("Did you change it yourself?")? {
            return stop("nothing was changed");
        }
        let new = serde_json::to_vec(&connect).map_err(io::Error::from)?;
        records::replace(&place.connect(), &new)?;
        self.say("Done.")?;
        Ok(())
    }

    /// Lets an account ask for root through Keyholder.
    ///
    /// # Errors
    ///
    /// It may not, or can't be checked.
    pub fn account_add(&mut self, place: &Place, name: &str) -> Done {
        added(place)?;
        let groups = place.trust().with(|t| t.root_groups.clone())?;
        let who = account::check(name, &groups).map_err(|e| {
            Stopped(format!(
                "{e}.\nThe AI needs an account of its own that has no way to root."
            ))
        })?;
        let other = place.trust().with(|t| {
            let other = t.account(who.uid).filter(|o| *o != name).map(str::to_owned);
            if other.is_none() {
                t.add_account(name, who.uid);
            }
            other
        })?;
        if let Some(o) = other {
            return stop(format!(
                "{name} is the same account as {o}, which was added"
            ));
        }
        self.say(format!(
            "Added {name}. It may ask only for what the policy allows it."
        ))?;
        Ok(())
    }

    /// Takes that away again.
    ///
    /// # Errors
    ///
    /// It wasn't added.
    pub fn account_remove(&mut self, place: &Place, name: &str) -> Done {
        added(place)?;
        if !place.trust().with(|t| t.remove_account(name))? {
            return stop(format!("{} was not added", shown(name)));
        }
        self.say(format!("Removed {name}. It can't ask for anything here."))?;
        Ok(())
    }

    /// Adds a group to those that amount to root, or removes one that was added.
    ///
    /// # Errors
    ///
    /// It isn't one that was added.
    pub fn group(&mut self, place: &Place, name: &str, add: bool) -> Done {
        added(place)?;
        let changed = place.trust().with(|t| {
            let before = t.root_groups.len();
            t.root_groups.retain(|g| g != name);
            let there = before != t.root_groups.len();
            if add {
                t.root_groups.push(name.to_owned());
            }
            there != add
        })?;
        let name = shown(name);
        match (changed, add) {
            (true, true) => self.say(format!("Accounts in {name} can't use kh sudo now."))?,
            (true, false) => self.say(format!("{name} no longer counts as root."))?,
            (false, true) => self.say(format!("{name} was already there."))?,
            (false, false) => {
                return stop(format!("{name} was not added here, or is built in"));
            }
        }
        Ok(())
    }

    /// Returns where Keyholder says that its broker is.
    fn fetch(&mut self, place: &Place) -> io::Result<Option<String>> {
        match refresh(&place.net(), &place.trust(), &place.records()?, None, None) {
            Ok(broker) => Ok(broker),
            Err(e) if e.kind() != io::ErrorKind::NotConnected => {
                self.say(format!(
                    "{e}. This is the newest that this machine has seen."
                ))?;
                Ok(None)
            }
            Err(_) => {
                self.say(
                    "Keyholder can't be reached. This is the newest that this machine has seen.",
                )?;
                Ok(None)
            }
        }
    }

    /// Asks about the address that this machine will send its token to for a value, if it is a new one. Returns that
    /// address once the owner agreed. A hacked Keyholder could name a place of its own, and this is where that shows.
    fn look_at_broker(
        &mut self,
        t: &Trust,
        hint: Option<String>,
    ) -> Result<Option<String>, Stopped> {
        let Some(new) = hint.filter(|h| plain_https(h).is_some()) else {
            if t.broker().is_none() {
                self.say(
                    "\nKeyholder named no broker that this machine could fetch values from. Nothing can be delivered until \
                     you have run: kh-hostd trust broker",
                )?;
            }
            return Ok(None);
        };
        if t.broker() == Some(new.as_str()) {
            return Ok(None);
        }
        if let Some(old) = t.broker() {
            self.say(format!("\nUntil now the broker was at {old}."))?;
        }
        self.say(format!(
            "\nKeyholder says that its broker is at {}. This machine would fetch values there, and send it its token.",
            shown(&new)
        ))?;
        if !self.yes("Is that the address that you set up for Keyholder's broker?")? {
            return stop("nothing was accepted");
        }
        Ok(Some(new))
    }

    /// Accepts where the broker is, the first time and after it has moved.
    ///
    /// # Errors
    ///
    /// The owner doesn't agree, or Keyholder can't say where it is.
    pub fn trust_broker(&mut self, place: &Place) -> Done {
        added(place)?;
        let hint = self.fetch(place)?;
        if hint.is_none() {
            return stop("Keyholder named no broker. Nothing was changed");
        }
        let t = place.trust().with(|t| t.clone())?;
        match self.look_at_broker(&t, hint)? {
            Some(new) => {
                place.trust().with(|t| t.pin_broker(new))?;
                self.say("Done.")?;
            }
            None => self.say(match t.broker() {
                Some(b) => format!("The broker is at {b}."),
                None => "Nothing was changed.".to_owned(),
            })?,
        }
        Ok(())
    }

    /// Shows what is allowed now.
    ///
    /// # Errors
    ///
    /// It can't be read.
    pub fn policy_show(&mut self, place: &Place) -> Done {
        added(place)?;
        let t = place.trust().with(|t| t.clone())?;
        self.say(format!("In force: policy {}", t.in_force().serial))?;
        for (path, value) in t.in_force().facts() {
            self.say(format!("  {path} = {value}"))?;
        }
        self.say("Accounts added here:")?;
        for (a, uid) in t.accounts() {
            self.say(format!("  {} (uid {uid})", shown(a)))?;
        }
        for g in &t.root_groups {
            self.say(format!("Also counts as root: the group {}", shown(g)))?;
        }
        if let Some(p) = t.pending() {
            self.say(format!(
                "Policy {} waits for you: kh-hostd policy accept",
                p.serial
            ))?;
        }
        if !t.pending_keys().is_empty() {
            self.say("A new passkey waits for you: kh-hostd trust accept")?;
        }
        if let Some(l) = t.no_key_left() {
            self.say(l)?;
        }
        Ok(())
    }

    /// Shows what a waiting policy changes, and accepts exactly that.
    ///
    /// # Errors
    ///
    /// Nothing was accepted.
    pub fn policy_accept(&mut self, place: &Place) -> Done {
        added(place)?;
        let hint = self.fetch(place)?;
        let (mark, t) = place.trust().with(|t| (t.pending_mark(), t.clone()))?;
        let look = look_at_folders(&t, t.pending().unwrap_or(t.in_force()))?;
        let Some(new) = t.pending() else {
            if !look.changed {
                self.say("Nothing waits.")?;
                return Ok(());
            }
            self.say("Not every folder on your list is the one that you accepted before:\n")?;
            for line in &look.lines {
                self.say(format!("  {line}"))?;
            }
            if !self.yes("\nMay these be lent, when you approve it?")? {
                return stop("nothing was accepted");
            }
            place.trust().with(|t| t.pin_folders(look.pins))?;
            self.say("Done.")?;
            return Ok(());
        };
        self.say(format!("Policy {} changes this:\n", new.serial))?;
        for line in t.in_force().difference(new) {
            self.say(format!("  {line}"))?;
        }
        for a in new
            .accounts
            .keys()
            .filter(|a| !t.accounts().contains_key(*a))
        {
            self.say(format!(
                "\n{a} was not added on this machine, so it can't ask for anything yet."
            ))?;
        }
        if !look.lines.is_empty() {
            self.say("\nThe folders:")?;
        }
        for line in &look.lines {
            self.say(format!("  {line}"))?;
        }
        for (account, identity, ssh) in new
            .accounts
            .iter()
            .filter_map(|(a, g)| Some((a, g.identity, g.ssh.as_ref()?)))
        {
            // The owner compared the old key as one AI's. For another AI, nothing was compared yet.
            let old = (t.in_force().accounts.get(account))
                .filter(|g| g.identity == identity)
                .and_then(|g| g.ssh.as_ref());
            if old == Some(ssh) {
                continue;
            }
            let from = if ssh.from.is_empty() {
                "ANY address".to_owned()
            } else {
                Vec::from_iter(ssh.from.iter().map(String::as_str)).join(", ")
            };
            let Some(print) = ssh.key().map(|k| k.fingerprint()) else {
                return stop(format!(
                    "the SSH key for {account} can't be read: nothing was accepted"
                ));
            };
            self.say(format!(
                "\nAn AI may ask to log in as {account} over SSH, from {from}, for {} minutes at most.\n  Its key: {print}",
                ssh.max_minutes
            ))?;
            // A hacked Keyholder could have put its own key there. This is where that shows.
            if old.is_none_or(|o| o.key != ssh.key)
                && !self
                    .yes("Run \"kh ssh key\" on the AI's machine. Does it show the same key?")?
            {
                return stop("nothing was accepted");
            }
        }
        for (name, rule) in &new.deliveries {
            if t.in_force().deliveries.get(name) == Some(rule) {
                continue;
            }
            let place = match &rule.to {
                Target::Credential { name } => format!("as the systemd credential {name}"),
                Target::File { path, reader } => {
                    let who = match reader {
                        Reader::User(_) => "user",
                        Reader::Group(_) => "group",
                    };
                    format!("in the file {path}, for the {who} {}", reader.name())
                }
            };
            self.say(format!(
                "\nDelivery {name}: the value of the key \"{}\" may go to {}, {place}.{}\n  An AI that controls what this service does can make it reveal the value.",
                rule.key_name,
                rule.service,
                if rule.restart { " The service restarts." } else { "" }
            ))?;
        }
        let mut broker = None;
        if !new.deliveries.is_empty() {
            broker = self.look_at_broker(&t, hint)?;
            let ais = every_ai(&t, new).map_err(|e| Stopped(e.message))?;
            for (name, rule) in &new.deliveries {
                // A file that an AI could read is wrong whatever becomes of the service. One that isn't set up yet is not.
                if let Target::File { reader, .. } = &rule.to
                    && let Err(e) = check_reader(reader, &ais)
                    && e.rule != "no_such_reader"
                {
                    return stop(format!(
                        "delivery {name}: {}. Nothing was accepted",
                        e.message
                    ));
                }
            }
            for (name, e) in look_at_deliveries(place, &ais, new) {
                self.say(format!(
                    "\nAs this machine is now, delivery {name} would be refused: {}",
                    shown(&e.message)
                ))?;
            }
        }
        if !self.yes("\nAllow this on this machine?")? {
            return stop("nothing was accepted");
        }
        place
            .trust()
            .with(|t| {
                t.accept_policy(&mark).map(|()| {
                    t.pin_folders(look.pins);
                    if let Some(b) = broker {
                        t.pin_broker(b);
                    }
                })
            })?
            .map_err(|e| Stopped(e.to_string()))?;
        // So that the machine's page shows it. The service does the same within a minute.
        let _ = refresh(&place.net(), &place.trust(), &place.records()?, None, None);
        self.say("Done.")?;
        Ok(())
    }

    /// Removes everything that is allowed, without Keyholder.
    ///
    /// # Errors
    ///
    /// It is still there.
    pub fn policy_drop(&mut self, place: &Place) -> Done {
        added(place)?;
        place.trust().with(Trust::drop_policy)?;
        self.say("Nothing is allowed here now. The next policy that you save has to be accepted.")?;
        Ok(())
    }

    /// Shows each new passkey, and accepts the ones the owner knows.
    ///
    /// # Errors
    ///
    /// The one being shown was not accepted.
    pub fn trust_accept(&mut self, place: &Place) -> Done {
        added(place)?;
        self.fetch(place)?;
        let t = place.trust().with(|t| t.clone())?;
        let ids: Vec<String> = t.pending_keys().iter().map(|k| k.id.clone()).collect();
        if ids.is_empty() {
            self.say(t.no_key_left().unwrap_or("Nothing waits."))?;
        }
        for id in ids {
            let (mark, key) = place.trust().with(|t| {
                let key = t.pending_keys().iter().find(|k| k.id == id).cloned();
                (t.pending_mark(), key)
            })?;
            let Some(key) = key else { continue };
            self.say(format!(
                "New passkey {}\n  {}",
                shown(&key.nickname),
                key.fingerprint()
            ))?;
            if !self.yes("Is this the same as on Keyholder's page, and yours?")? {
                self.say("Not accepted.")?;
                continue;
            }
            place
                .trust()
                .with(|t| t.accept_passkey(&mark, &id))?
                .map_err(|e| Stopped(e.to_string()))?;
            self.say("Accepted.")?;
        }
        Ok(())
    }

    /// Shows the folders that are lent now.
    ///
    /// # Errors
    ///
    /// They can't be read.
    pub fn folder_list(&mut self, place: &Place) -> Done {
        let folders = place.folders();
        let all = folders.all()?;
        if all.is_empty() {
            self.say("No folder is lent.")?;
        }
        for id in all {
            match folders.load(id) {
                Ok(u) => {
                    let d = &u.loan.doc;
                    let how = if d.write { "to write to" } else { "to read" };
                    let line = format!("{id}  {} for {} {how}", shown(&d.path), shown(&d.account));
                    self.say(line)?;
                }
                Err(e) => self.say(format!("{id}  can't be read: {}", shown(&e.to_string())))?,
            }
        }
        Ok(())
    }

    /// Ends one loan, or all of them, without Keyholder.
    ///
    /// # Errors
    ///
    /// Something is left.
    pub fn folder_end(&mut self, place: &Place, which: &str) -> Done {
        let folders = place.folders();
        let all = folders.all()?;
        let ids = if which == "all" {
            all
        } else {
            let Some(id) = all.into_iter().find(|id| id.to_string() == which) else {
                return stop(format!("{} is not lent", shown(which)));
            };
            vec![id]
        };
        if ids.is_empty() {
            self.say("No folder is lent.")?;
            return Ok(());
        }
        for id in &ids {
            folders.ask_to_end(*id)?;
        }
        // While the service runs, only it touches the folders.
        if let Some(_lock) = folders.lock()? {
            let left = folders.close(&ids)?;
            if !left.is_empty() {
                return stop(format!("something is left: {}", shown(&left.join("; "))));
            }
            self.say("Taken back. The service hands over the AI's files when it runs again.")?;
            return Ok(());
        }
        for _ in 0..END_TIME.as_secs() {
            let all = folders.all()?;
            if !ids.iter().any(|id| all.contains(id)) {
                self.say("Taken back.")?;
                return Ok(());
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        stop("it isn't taken back wholly yet. The service goes on: see journalctl -u kh-hostd")
    }

    /// Shows the values that are delivered to services here.
    ///
    /// # Errors
    ///
    /// They can't be read.
    pub fn delivery_list(&mut self, place: &Place) -> Done {
        let all = deliver::keeper::all(&place.deliveries())?;
        if all.is_empty() {
            self.say("Nothing is delivered.")?;
        }
        for (id, d) in all {
            let line = format!(
                "{id}  {} to {}, asked for by {}",
                shown(&d.rule.key_name),
                shown(&d.rule.service),
                shown(&d.account)
            );
            self.say(line)?;
        }
        Ok(())
    }

    /// Removes one delivered value, or all, without Keyholder.
    ///
    /// # Errors
    ///
    /// Something is left.
    pub fn delivery_end(&mut self, place: &Place, which: &str) -> Done {
        let at = place.deliveries();
        let known = || -> io::Result<Vec<DeliveryId>> {
            let all = deliver::keeper::all(&at)?;
            Ok(all.into_iter().map(|(id, _)| id).collect())
        };
        let mut ids = known()?;
        if which != "all" {
            ids.retain(|id| id.to_string() == which);
            if ids.is_empty() {
                return stop(format!("{} is not delivered", shown(which)));
            }
        }
        if ids.is_empty() {
            self.say("Nothing is delivered.")?;
            return Ok(());
        }
        let removed = "Removed. A service that runs still knows the value until it stops. If the value must not be used \
                       any more, change it where it is from.";
        // While the service runs, only it touches them.
        if let Some(_lock) = place.folders().lock()? {
            place.take_deliveries(place.files())?.remove_now(&ids)?;
            return Ok(self.say(removed)?);
        }
        for id in &ids {
            deliver::keeper::ask_to_remove(&at, *id)?;
        }
        for _ in 0..END_TIME.as_secs() {
            let left = known()?;
            if !ids.iter().any(|id| left.contains(id)) {
                return Ok(self.say(removed)?);
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        stop(
            "it isn't removed wholly yet, and the service goes on. To see why: journalctl -u kh-hostd",
        )
    }

    /// Removes what the service left half written of a delivery, if it was killed.
    ///
    /// # Errors
    ///
    /// Something is left.
    pub fn delivery_close(&mut self, place: &Place) -> Done {
        let Some(_lock) = place.folders().lock()? else {
            return stop("the service runs, and looks after the deliveries itself");
        };
        if deliver::keeper::all(&place.deliveries())?.is_empty() {
            return Ok(());
        }
        Ok(place.take_deliveries(place.files())?.close()?)
    }

    /// Takes back all access until the service runs again.
    ///
    /// # Errors
    ///
    /// Something is left.
    pub fn folder_close(&mut self, place: &Place) -> Done {
        let folders = place.folders();
        let Some(_lock) = folders.lock()? else {
            return stop("the service runs, and looks after the folders itself");
        };
        // Whatever else is left: a service that died may have left a terminal frozen.
        folders.freezer().thaw()?;
        if folders.all()?.is_empty() {
            return Ok(());
        }
        let left = folders.close(&folders.all()?)?;
        if !left.is_empty() {
            return stop(format!("something is left: {}", shown(&left.join("; "))));
        }
        self.say("Every lent folder is closed until the service runs again.")?;
        Ok(())
    }

    /// Shows what changed in a lent folder, while it is lent and for 90 days after that.
    ///
    /// # Errors
    ///
    /// Nothing is kept of such a loan, or it can't be read.
    pub fn activity_show(&mut self, place: &Place, loan: &str) -> Done {
        let Ok(id) = FolderLoanId::parse(loan) else {
            return stop(
                "a folder's id looks like g_01jfz3q8w2k7m4n6p8r0s2t4va; Keyholder shows it with the folder",
            );
        };
        let dir = place.files_of(id);
        let Some((files, _)) = changes(&dir, Limits::CONSOLE)? else {
            return stop("nothing is kept here about that folder");
        };
        if files.is_empty() {
            self.say("No file in it was found changed. Renames are in the record alone.")?;
        }
        for c in files {
            let size = |s: Option<u64>| s.map_or("not there".to_owned(), |s| format!("{s} bytes"));
            self.say(format!(
                "\n{}  ({} before, {} after)",
                shown(&c.path),
                size(c.was),
                size(c.now)
            ))?;
            if !c.programs.is_empty() {
                self.say(format!("  opened by {}", shown(&c.programs.join(", "))))?;
            }
            if c.unexplained {
                self.say("  changed by someone else too, or it isn't known by whom")?;
            }
            match c.lines {
                _ if c.same => self.say("  it holds the same as before")?,
                None => self.say(format!("  {NO_TEXT}"))?,
                Some(t) => {
                    for l in t.lines() {
                        self.say(format!("  {}", shown(l)))?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Sets the machine's SSH server up for the accounts that the rules let an AI visit. One that they no longer do
    /// stays shut.
    ///
    /// # Errors
    ///
    /// Why not. The server is as before then, unless it says otherwise.
    pub fn ssh_setup(&mut self, place: &Place) -> Done {
        added(place)?;
        let t = place.trust().with(|t| t.clone())?;
        let accounts = visited(&t);
        if accounts.is_empty() {
            return stop(
                "the rules in force let no AI visit an account here. If you just saved such rules: kh-hostd policy accept",
            );
        }
        let server = place.ssh()?;
        let known = server.accounts()?;
        for a in accounts.keys() {
            let Some(uid) = t.accounts().get(a) else {
                return stop(format!("{a} was not added here: kh-hostd account add {a}"));
            };
            let who = ssh::check_account(a, &t.root_groups)?;
            if who.uid != *uid {
                return stop(format!("{a} is another account than when it was added"));
            }
            // Later, whatever runs under it outside a visit is ended. That must not hit an account that is in use.
            let runs = ssh::running(*uid)?;
            if !known.contains(a) && !runs.is_empty() {
                return stop(format!(
                    "something runs under {a}: {}. An account for visits is for nothing else. Make a new one, or end \
                     these first",
                    shown(&runs.join(", "))
                ));
            }
        }
        self.say("The SSH server gets settings of its own for:")?;
        for a in accounts.keys() {
            self.say(format!("  {a}"))?;
        }
        self.say(format!(
            "They get in only during a visit that you approved, with the key in the rules. Their own authorized_keys, \
             passwords and certificates stop counting. Nobody else's settings change, and that is checked.\nThis writes \
             {} and has the server read its settings again. Open sessions go on.",
            server.file.display()
        ))?;
        for a in known.iter().filter(|a| !accounts.contains_key(*a)) {
            self.say(format!(
                "The rules no longer let an AI visit {}. Nobody gets in to it over SSH until you let it go: \
                 sudo kh-hostd ssh release {0}",
                shown(a)
            ))?;
        }
        if !self.yes("Go on?")? {
            return stop("nothing was changed");
        }
        server.setup(&accounts.into_keys().collect())?;
        self.say("Done. The lock was tried for each: refused, let in with a key made for that, refused again.")?;
        Ok(())
    }

    /// Takes those settings away again, for one account or for all.
    ///
    /// # Errors
    ///
    /// Why not. The server is as before then, unless it says otherwise.
    pub fn ssh_release(&mut self, server: &Server, which: Option<&str>) -> Done {
        let known = server.accounts()?;
        if known.is_empty() && !server.file.try_exists()? {
            self.say("The SSH server has no settings from Keyholder.")?;
            return Ok(());
        }
        let wanted = match which {
            None => known.clone(),
            Some(a) if known.contains(a) => BTreeSet::from([a.to_owned()]),
            Some(a) => {
                return stop(format!(
                    "the SSH server has no settings from Keyholder for {}",
                    shown(a)
                ));
            }
        };
        let mut go = BTreeSet::new();
        for a in &wanted {
            let was = self.show_keys(server, a)?;
            if self.yes(&format!("Let {} go?", shown(a)))? {
                // Something of the AI's may still run.
                if texts(&server.own_keys(a)?) != was {
                    return stop(format!(
                        "the keys of {} have just changed. Nothing was changed here. Look again",
                        shown(a)
                    ));
                }
                go.insert(a.clone());
            }
        }
        if go.is_empty() && !wanted.is_empty() {
            return stop("nothing was changed");
        }
        server.release(&go)?;
        let list = |all: BTreeSet<&String>| all.into_iter().map(|a| shown(a)).collect::<Vec<_>>();
        self.say(format!(
            "Done. No AI can visit these here now, and the SSH server treats them like any other account: {}",
            list(go.iter().collect()).join(", ")
        ))?;
        let left = list(wanted.difference(&go).collect());
        if left.is_empty() {
            return Ok(());
        }
        stop(format!(
            "nobody gets in to these over SSH, as before: {}",
            left.join(", ")
        ))
    }

    /// Shows who gets in to an account once it is let go, and returns that.
    fn show_keys(&mut self, server: &Server, account: &str) -> Result<Vec<String>, Stopped> {
        let files = server.own_keys(account)?;
        let account = shown(account);
        self.say(format!(
            "Now nobody gets in to {account} over SSH without a visit. Once you let it go, its own keys count again. An \
             AI that visited it may have left one."
        ))?;
        let mut none = true;
        for (path, text) in &files {
            let at = shown(&path.to_string_lossy());
            match text {
                Err(e) => {
                    none = false;
                    self.say(format!("  {at}: {e}. Look at it yourself first"))?;
                }
                Ok(t) => {
                    let lines = t.lines().map(str::trim);
                    for l in lines.filter(|l| !l.is_empty() && !l.starts_with('#')) {
                        none = false;
                        self.say(format!("  {at}: {}", shown(l)))?;
                    }
                }
            }
        }
        self.say(if none {
            "It has no keys now. Programs that an AI set up to start by themselves, such as a cron job, don't show here."
        } else {
            "These get in then. If you don't know one, answer no and delete it first. Programs that an AI set up to \
             start by themselves, such as a cron job, don't show here."
        })?;
        Ok(texts(&files))
    }

    /// Shows the visits that are open now.
    ///
    /// # Errors
    ///
    /// They can't be read.
    pub fn ssh_list(&mut self, place: &Place) -> Done {
        let all = ssh::visits::all(&place.visits())?;
        if all.is_empty() {
            self.say("No visit is open.")?;
        }
        for (id, d) in all {
            self.say(format!("{id}  to {}", shown(&d.account)))?;
        }
        Ok(())
    }

    /// Ends one visit, or all of them, without Keyholder.
    ///
    /// # Errors
    ///
    /// Something is left.
    pub fn ssh_end(&mut self, place: &Place, which: &str) -> Done {
        let at = place.visits();
        // While the service runs, only it touches the visits. Without it none may stay open, whichever was named.
        if let Some(_lock) = place.folders().lock()? {
            return self.ssh_closed(place, "console");
        }
        let all = ssh::visits::all(&at)?;
        let ids: Vec<_> = if which == "all" {
            all.iter().map(|(id, _)| *id).collect()
        } else {
            vec![ssh::visits::find(&all, which)?]
        };
        for id in &ids {
            ssh::visits::ask_to_end(&at, *id)?;
        }
        for _ in 0..END_TIME.as_secs() {
            let left = ssh::visits::all(&at)?;
            if !left.iter().any(|(id, _)| ids.contains(id)) {
                self.say("Ended. Everything that ran under the account was ended too.")?;
                return Ok(());
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        stop("it isn't ended wholly yet. The service goes on: see journalctl -u kh-hostd")
    }

    /// Ends every visit after the service stopped.
    ///
    /// # Errors
    ///
    /// Something is left.
    pub fn ssh_close(&mut self, place: &Place) -> Done {
        let Some(_lock) = place.folders().lock()? else {
            return stop("the service runs, and looks after the visits itself");
        };
        self.ssh_closed(place, "helper_stopped")
    }

    fn ssh_closed(&mut self, place: &Place, why: &str) -> Done {
        // No test of the helper's runs without it, so nothing under the accounts is spared.
        let nowhere = Path::new("/nonexistent");
        ssh::visits::close(&place.visits(), &place.run.join("ssh"), nowhere, why)?;
        self.say("No visit is open.")?;
        Ok(())
    }

    /// Lets recording start again after records were lost.
    ///
    /// # Errors
    ///
    /// The owner didn't say `yes`, or it can't be written down.
    pub fn recording_resume(&mut self, place: &Place) -> Done {
        added(place)?;
        let places = place.recording();
        if !recording::is_lost(&places)? {
            self.say("No records were lost since you last looked.")?;
            return Ok(());
        }
        self.say(format!(
            "Records of what the AIs' accounts did here were lost. An AI can cause that on purpose, by doing very \
             much very fast.\nWhat was recorded before and after it is in {}, and the audit daemon's own copy in \
             {AUDITD_LOG}.",
            places.log.display()
        ))?;
        if !self.yes("Let root tasks and folder access start again?")? {
            return stop("nothing was changed");
        }
        recording::resume(&places)?;
        self.say("They can start again within a minute, if everything else is well.")?;
        Ok(())
    }

    /// Looks for what the owner should know about this machine. Returns whether all is well.
    ///
    /// # Errors
    ///
    /// The look itself failed.
    pub fn doctor(&mut self, place: &Place) -> Result<bool, Stopped> {
        added(place)?;
        let mut well = true;
        let mut bad = |c: &mut Self, line: String| {
            well = false;
            c.say(format!("PROBLEM  {line}"))
        };
        match can_run() {
            Ok(()) => self.say("ok       runs can be ended here")?,
            Err(e) => bad(self, e.to_string())?,
        }
        let records = place.records()?;
        let mut hint = None;
        match refresh(&place.net(), &place.trust(), &records, None, None) {
            Ok(broker) => {
                self.say("ok       Keyholder answers")?;
                hint = Some(broker);
            }
            Err(e) if e.kind() != io::ErrorKind::NotConnected => bad(self, e.to_string())?,
            Err(_) => bad(
                self,
                "Keyholder can't be reached. If its certificate has a new authority, run: kh-hostd trust ca".to_owned(),
            )?,
        }
        let t = place.trust().with(|t| t.clone())?;
        let apart = self.doctor_beside(place, &t)?;
        match t.no_key_left() {
            None => self.say(format!("ok       {} trusted passkey(s)", t.keys().len()))?,
            Some(l) => bad(self, l.to_owned())?,
        }
        for (a, uid) in t.accounts() {
            match account::check(a, &t.root_groups) {
                Ok(w) if w.uid == *uid => {
                    self.say(format!("ok       account {}", shown(a)))?;
                    if could_read(&w, Path::new(AUDITD_LOG))? {
                        bad(
                            self,
                            format!(
                                "{} can read {AUDITD_LOG}, which holds every command as it was typed. Only root \
                                 should: chmod 700 {AUDITD_LOG}",
                                shown(a)
                            ),
                        )?;
                    }
                }
                Ok(_) => bad(
                    self,
                    format!("{} is another account than when it was added", shown(a)),
                )?,
                Err(e) => bad(self, e.to_string())?,
            }
        }
        match recording::last_found(&place.recording()) {
            Ok(None) => self.say("ok       what the accounts do is recorded")?,
            Ok(Some(why)) => bad(
                self,
                format!("recording has stopped, and then no root command can run: {why}"),
            )?,
            Err(e) => bad(
                self,
                format!("the state of the recording can't be read: {e}"),
            )?,
        }
        for (a, uid) in t.accounts() {
            let lends = t
                .section()
                .accounts
                .get(a)
                .is_some_and(|g| !g.folders.is_empty());
            if lends && let Err(e) = check_ranges(a, *uid) {
                bad(self, format!("no folder can be lent: {}", e.message))?;
            }
            if lends && place.folders().freezer().ends_all(&Uids::of(a, *uid)?)? {
                self.say(format!(
                    "note     closing a folder now would end every program of {}, not only those that use it, because some \
                     of them share a cgroup with other programs and can't be paused. Start its programs in a login or \
                     a service of their own",
                    shown(a)
                ))?;
            }
        }
        if let Err(e) = check_kernel()
            && !t.listed_folders().is_empty()
        {
            bad(self, e.message)?;
        }
        if look_at_folders(&t, t.in_force())?.changed {
            bad(
                self,
                "a folder on your list isn't the one that you accepted, so it isn't lent: kh-hostd policy accept"
                    .to_owned(),
            )?;
        }
        for id in place.folders().all()? {
            self.say(format!("note     the folder loan {id} isn't over"))?;
        }
        for line in look_at_ssh(place, &t) {
            bad(self, line)?;
        }
        for (id, d) in ssh::visits::all(&place.visits())? {
            self.say(format!(
                "note     the visit {id} to {} is open",
                shown(&d.account)
            ))?;
        }
        for (id, d) in deliver::keeper::all(&place.deliveries())? {
            self.say(format!(
                "note     {} is delivered to {}: {id}",
                shown(&d.rule.key_name),
                shown(&d.rule.service)
            ))?;
        }
        if !t.in_force().deliveries.is_empty() {
            let line = match (t.broker(), &hint) {
                (None, _) => Some(
                    "no value can be delivered until you accept the broker's address: kh-hostd trust broker"
                        .to_owned(),
                ),
                (Some(old), Some(new)) if new.as_deref() != Some(old) => Some(format!(
                    "no value can be delivered, because Keyholder says that its broker is at {}, and you accepted {old}. \
                     If you moved it: kh-hostd trust broker",
                    new.as_deref().map_or("no address".to_owned(), shown)
                )),
                _ => None,
            };
            if let Some(line) = line {
                bad(self, line)?;
            }
            match every_ai(&t, t.in_force()) {
                Ok(ais) => {
                    for (name, e) in look_at_deliveries(place, &ais, t.in_force()) {
                        let why = shown(&e.message);
                        bad(self, format!("delivery {name} would be refused: {why}"))?;
                    }
                }
                Err(e) => bad(self, e.message)?,
            }
        }
        match records.low_disk() {
            Ok(false) => self.say("ok       disk space")?,
            Ok(true) => bad(
                self,
                "the disk is almost full, and then no root command can run".to_owned(),
            )?,
            Err(e) => bad(self, format!("the disk space can't be read: {e}"))?,
        }
        if let Some(o) = records.open_run()? {
            self.say(format!(
                "note     {} runs now, or its result hasn't reached Keyholder",
                o.id
            ))?;
        }
        self.say("\nThese can also lead to root, and the helper doesn't check them. Look for ones you don't know.")?;
        self.say("\nPrograms that run as root for anyone who may start them:")?;
        for p in as_root() {
            self.say(format!("  {}", shown(&p)))?;
        }
        self.say("\nPolkit rules:")?;
        for d in [
            "/etc/polkit-1/rules.d",
            "/run/polkit-1/rules.d",
            "/usr/local/share/polkit-1/rules.d",
            "/usr/share/polkit-1/rules.d",
            "/etc/polkit-1/localauthority",
        ] {
            for e in fs::read_dir(d).into_iter().flatten().flatten() {
                self.say(format!("  {}", shown(&e.path().to_string_lossy())))?;
            }
        }
        Ok(well && apart)
    }
}

/// The files of keys, to compare them.
fn texts(files: &[(PathBuf, io::Result<String>)]) -> Vec<String> {
    let one = |(p, t): &(PathBuf, io::Result<String>)| format!("{} {t:?}", p.display());
    files.iter().map(one).collect()
}

/// The accounts that the rules in force let an AI visit, with the addresses it may come from.
fn visited(t: &Trust) -> BTreeMap<String, Vec<IpAddr>> {
    let one = |(a, g): (&String, &Grant)| {
        let from = g.ssh.as_ref()?.from.iter();
        // The first address of a range stands for all of it.
        let ip = |f: &String| f.split('/').next()?.parse().ok();
        Some((a.clone(), from.filter_map(ip).collect()))
    };
    t.in_force().accounts.iter().filter_map(one).collect()
}

/// What is wrong with the SSH server or the accounts for visits, if the owner uses them.
fn look_at_ssh(place: &Place, t: &Trust) -> Vec<String> {
    let accounts = visited(t);
    let server = match place.ssh() {
        Ok(s) => s,
        Err(_) if accounts.is_empty() => return Vec::new(),
        Err(e) => return vec![e.to_string()],
    };
    let known = match server.accounts() {
        Ok(k) => k,
        Err(e) => return vec![format!("{}: {e}", server.file.display())],
    };
    if accounts.is_empty() && known.is_empty() {
        return Vec::new();
    }
    let mut all = Vec::new();
    if let Err(e) = server.check_running() {
        all.push(e.to_string());
    }
    for (a, from) in &accounts {
        let who = match ssh::check_account(a, &t.root_groups) {
            Ok(w) => w,
            Err(e) => {
                all.push(format!("no visit can be opened: {e}"));
                continue;
            }
        };
        if !known.contains(a) {
            all.push(format!(
                "the SSH server isn't set up for {a}: kh-hostd ssh setup"
            ));
            continue;
        }
        if let Err(e) = server.check(a, from) {
            all.push(format!("no visit can be opened: {e}"));
        }
        let doors = account::group_names(&who.gids)
            .map_err(ssh::Trouble::from)
            .and_then(|g| server.doors(a, &g));
        match doors {
            Ok(d) => all.extend(
                d.iter()
                    .map(|d| format!("the SSH server may keep {a} out: {}", shown(d))),
            ),
            Err(e) => all.push(e.to_string()),
        }
    }
    let left = known.iter().filter(|a| !accounts.contains_key(*a));
    all.extend(left.map(|a| {
        format!(
            "the rules no longer let an AI visit {}, and nobody gets in to it over SSH until you let it go: \
             kh-hostd ssh release {0}",
            shown(a)
        )
    }));
    match server.stale() {
        Ok(Some(true)) => all.push(
            "the SSH server's settings were changed since it last read them: systemctl reload ssh (or sshd)".to_owned(),
        ),
        Ok(_) => {}
        Err(e) => all.push(e.to_string()),
    }
    match ssh::server::other_servers() {
        Ok(o) => all.extend(o.iter().map(|o| {
            format!(
                "{o} runs here, which can be an SSH server of its own. If it is, an AI may get in that way with no visit"
            )
        })),
        Err(e) => all.push(format!("the machine's processes can't be listed: {e}")),
    }
    all
}

/// Whether this machine can end a run, tried out in the shell's own cgroup.
fn can_run() -> Done {
    let r = Runner::here().map_err(|e| Stopped(e.to_string()))?;
    let _ = fs::remove_dir(r.cgroups);
    Ok(())
}

/// What of Keyholder or a vault is on this machine.
fn signs(place: &Place, accounts: &BTreeMap<String, u32>) -> Result<Vec<Sign>, Stopped> {
    let looked = Ais::of(accounts).and_then(|ais| place.beside.look(&ais, Depth::All));
    looked.map_err(|e| {
        Stopped(format!(
            "whether Keyholder or its vault is on this machine can't be told: {e}"
        ))
    })
}

fn added(place: &Place) -> Done {
    if place.trust().exists()? {
        Ok(())
    } else {
        stop("this machine isn't added yet: kh-hostd enrol https://<your Keyholder>")
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

/// As browsers show it, over the certificate itself.
fn ca_fingerprint(base64: &str) -> String {
    use base64::Engine as _;
    let der = base64::engine::general_purpose::STANDARD.decode(base64);
    let Ok(der) = der else {
        return "not a certificate".to_owned();
    };
    let hex = hash(&der).to_ascii_uppercase();
    let pairs: Vec<&str> = (0..hex.len() / 2).map(|i| &hex[2 * i..2 * i + 2]).collect();
    pairs.join(":")
}

/// Reads the one certificate in a PEM file, as base64.
fn read_ca(file: &Path) -> Result<String, Stopped> {
    let text = fs::read_to_string(file).map_err(|e| Stopped(format!("{}: {e}", file.display())))?;
    let (begin, end) = ("-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----");
    let mut parts = text.split(begin).skip(1);
    match (parts.next().and_then(|p| p.split_once(end)), parts.next()) {
        (Some((b, _)), None) => Ok(b.split_whitespace().collect()),
        _ => stop(format!(
            "{} must hold one certificate, in PEM form",
            file.display()
        )),
    }
}

/// Connects to Keyholder, and returns the CA to pin.
fn find_keyholder(place: &Place, origin: &str, file: Option<&Path>) -> Result<String, Stopped> {
    let given = file.map(read_ca).transpose()?;
    let net = place.net_to(Source::Given(Connect {
        origin: origin.to_owned(),
        ca: given.iter().cloned().collect(),
        token: String::new(),
    }));
    let Reply::Found { ca, here } = net.call(Call::Find) else {
        return stop(format!(
            "no Keyholder with a certificate that this machine can trust answers at {}. If it has a CA of its own, give that with --ca",
            shown(origin)
        ));
    };
    if here && !place.beside.is_allowed() {
        return stop(
            "Keyholder runs on this machine, so root here is root over Keyholder. Don't add this one.",
        );
    }
    given
        .or(ca)
        .ok_or_else(|| Stopped("Keyholder's certificate authority can't be told".to_owned()))
}

/// The setuid-root and setgid-root programs, on every file system that these folders are on.
fn as_root() -> Vec<String> {
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for top in ["/", "/usr", "/usr/local", "/opt", "/var", "/home", "/srv"] {
        let Ok(m) = fs::symlink_metadata(top) else {
            continue;
        };
        if !m.is_dir() || seen.contains(&m.dev()) {
            continue;
        }
        seen.push(m.dev());
        let mut todo = vec![Path::new(top).to_owned()];
        while let Some(d) = todo.pop() {
            for e in fs::read_dir(d).into_iter().flatten().flatten() {
                let Ok(f) = e.metadata() else { continue };
                if f.is_dir() && f.dev() == m.dev() {
                    todo.push(e.path());
                }
                let mode = Mode::from_raw_mode(f.mode());
                if f.is_file()
                    && (mode.contains(Mode::SUID) && f.uid() == 0
                        || mode.contains(Mode::SGID) && f.gid() == 0)
                {
                    out.push(e.path().to_string_lossy().into_owned());
                }
            }
        }
    }
    out.sort();
    out
}
