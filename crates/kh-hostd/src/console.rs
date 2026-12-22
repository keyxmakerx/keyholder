//! What the owner does at the machine, as root: add it, add accounts, and accept what Keyholder can't widen alone.
//!
//! Everything shown here may come from Keyholder, so nothing is printed that could hide or move other text.

use crate::account;
use crate::daemon::Place;
use crate::netproc::Source;
use crate::program::{hash, hex};
use crate::records;
use crate::run::Runner;
use crate::service::{Net, refresh};
use crate::trust::Trust;
use crate::wire::{Call, Connect, Reply};
use kh_core::root::Section;
use kh_core::root::shown::check_line;
use kh_proof::enrol::{Answer, Code, MAX_ANSWER_BYTES};
use rustix::fs::{Mode, OFlags};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Read as _, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Why a command stopped, in words for the owner.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Stopped(String);

impl From<io::Error> for Stopped {
    fn from(e: io::Error) -> Self {
        Self(e.to_string())
    }
}

type Done = Result<(), Stopped>;

fn stop<T>(why: impl Into<String>) -> Result<T, Stopped> {
    Err(Stopped(why.into()))
}

/// Text from elsewhere, with anything that can't be shown written out.
fn shown(text: &str) -> String {
    if check_line(text).is_ok() {
        text.to_owned()
    } else {
        text.escape_default().to_string()
    }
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
        let trust = Trust::new(answer).map_err(|e| Stopped(e.to_string()))?;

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

    fn fetch(&mut self, place: &Place) -> io::Result<()> {
        if refresh(&place.net(), &place.trust(), &place.records()?).is_err() {
            self.say("Keyholder can't be reached. This is the newest that this machine has seen.")?;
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
        for (path, value) in facts(t.in_force()) {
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
        Ok(())
    }

    /// Shows what a waiting policy changes, and accepts exactly that.
    ///
    /// # Errors
    ///
    /// Nothing was accepted.
    pub fn policy_accept(&mut self, place: &Place) -> Done {
        added(place)?;
        self.fetch(place)?;
        let (mark, t) = place.trust().with(|t| (t.pending_mark(), t.clone()))?;
        let Some(new) = t.pending() else {
            self.say("Nothing waits.")?;
            return Ok(());
        };
        self.say(format!("Policy {} changes this:\n", new.serial))?;
        for line in difference(t.in_force(), new) {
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
        if !self.yes("\nAllow this on this machine?")? {
            return stop("nothing was accepted");
        }
        place
            .trust()
            .with(|t| t.accept_policy(&mark))?
            .map_err(|e| Stopped(e.to_string()))?;
        // So that the machine's page shows it. The service does the same within a minute.
        let _ = refresh(&place.net(), &place.trust(), &place.records()?);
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
        let ids: Vec<String> = place
            .trust()
            .with(|t| t.pending_keys().iter().map(|k| k.id.clone()).collect())?;
        if ids.is_empty() {
            self.say("Nothing waits.")?;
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
        match refresh(&place.net(), &place.trust(), &records) {
            Ok(()) => self.say("ok       Keyholder answers")?,
            Err(_) => bad(
                self,
                "Keyholder can't be reached. If its certificate has a new authority, run: kh-hostd trust ca".to_owned(),
            )?,
        }
        let t = place.trust().with(|t| t.clone())?;
        for (a, uid) in t.accounts() {
            match account::check(a, &t.root_groups) {
                Ok(w) if w.uid == *uid => self.say(format!("ok       account {}", shown(a)))?,
                Ok(_) => bad(
                    self,
                    format!("{} is another account than when it was added", shown(a)),
                )?,
                Err(e) => bad(self, e.to_string())?,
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
        Ok(well)
    }
}

/// Whether this machine can end a run, tried out in the shell's own cgroup.
fn can_run() -> Done {
    let r = Runner::here().map_err(|e| Stopped(e.to_string()))?;
    let _ = fs::remove_dir(r.cgroups);
    Ok(())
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
    if here && !place.beside_keyholder {
        return stop(
            "Keyholder runs on this machine, so root here is root over Keyholder. Don't add this one.",
        );
    }
    given
        .or(ca)
        .ok_or_else(|| Stopped("Keyholder's certificate authority can't be told".to_owned()))
}

/// Everything in a section but its serial, one fact to a line. Nothing can be left out: it goes by what is written.
fn facts(s: &Section) -> BTreeMap<String, String> {
    fn walk(path: &str, v: &Value, out: &mut BTreeMap<String, String>) {
        match v {
            Value::Object(m) if !m.is_empty() => {
                for (k, v) in m {
                    let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
                    let at = if k.bytes().all(plain) {
                        format!("{path}.{k}")
                    } else {
                        format!("{path}[{k:?}]")
                    };
                    walk(&at, v, out);
                }
            }
            v => {
                out.insert(shown(path), shown(&v.to_string()));
            }
        }
    }
    let mut out = BTreeMap::new();
    if let Ok(Value::Object(mut m)) = serde_json::to_value(s) {
        m.remove("serial");
        m.remove("host");
        m.retain(|_, v| *v != serde_json::json!({}) && *v != serde_json::json!([]));
        for (k, v) in &m {
            walk(k, v, &mut out);
        }
    }
    out
}

/// What is taken away (`-`) and what is new (`+`).
fn difference(old: &Section, new: &Section) -> Vec<String> {
    let (old, new) = (facts(old), facts(new));
    let mut paths: Vec<&String> = old.keys().chain(new.keys()).collect();
    paths.sort();
    paths.dedup();
    let mut out = Vec::new();
    for p in paths {
        let (a, b) = (old.get(p), new.get(p));
        if a != b {
            out.extend(a.map(|v| format!("- {p} = {v}")));
            out.extend(b.map(|v| format!("+ {p} = {v}")));
        }
    }
    out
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn section(v: Value) -> Section {
        let mut all = json!({
            "host": kh_core::id::HostId::from_parts(1, [1; 10]).unwrap(),
            "serial": 1, "accounts": {}, "tasks": {}, "alarms": [],
        });
        for (k, v) in v.as_object().unwrap() {
            all[k] = v.clone();
        }
        serde_json::from_value(all).unwrap()
    }

    #[test]
    fn the_difference_names_every_change_and_nothing_else() {
        let task = |unit: &str, timeout: u32| {
            json!({ "title": "Restart", "program": "/usr/bin/systemctl", "args": ["restart", unit],
                "timeout_secs": timeout })
        };
        let old = section(json!({ "tasks": { "restart": task("nginx", 60) } }));
        let new = section(
            json!({ "serial": 2, "tasks": { "restart": task("ssh", 60) }, "alarms": ["mount"] }),
        );
        assert_eq!(
            difference(&old, &new),
            [
                r#"+ alarms = ["mount"]"#,
                r#"- tasks.restart.args = ["restart","nginx"]"#,
                r#"+ tasks.restart.args = ["restart","ssh"]"#,
            ]
        );
        assert!(difference(&old, &old).is_empty());
        let all = difference(&section(json!({})), &old);
        assert!(
            all.contains(&"+ tasks.restart.timeout_secs = 60".to_owned()),
            "{all:?}"
        );
        assert!(
            all.iter().all(|l| l.starts_with('+')) && all.len() == 7,
            "{all:?}"
        );
    }

    #[test]
    fn text_from_elsewhere_can_hide_nothing() {
        assert_eq!(shown("My key"), "My key");
        assert_eq!(shown("a\u{1b}[2Kb"), "a\\u{1b}[2Kb");
        assert_eq!(shown("a\nb\u{202e}"), "a\\nb\\u{202e}");
    }
}
