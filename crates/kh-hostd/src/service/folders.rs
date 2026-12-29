//! From an agent's request for a folder until it is open. What comes after is the [`Keeper`]'s.
//!
//! [`Keeper`]: crate::folders::keeper::Keeper

use super::{
    Caller, EXPIRY_GRACE, Net, RUN_TTL, Service, Stop, boot_secs, failed, hung_up, keyholder_no,
    machine, new_id, random, refused, status,
};
use crate::folders::OpenError;
use crate::folders::keeper::Wanted;
use crate::folders::walk::{Names, Pin};
use crate::paths::Who;
use crate::program::hex;
use crate::records::Approval;
use crate::trust::Trust;
use crate::wire::{Call, Reply};
use kh_core::activity::Recording;
use kh_core::id::FolderLoanId;
use kh_core::root::Section;
use kh_core::root::folder::{FolderDoc, MAX_INCLUDED};
use kh_core::root::shown::shown;
use kh_core::root::talk::{Ask, Say, What};
use std::collections::BTreeMap;
use std::io::{Error, ErrorKind};
use std::os::unix::net::UnixStream;
use std::time::Duration;

/// How long `kh folder done` waits for the end.
const DONE_TIME: Duration = Duration::from_secs(50);

fn open_stop(e: OpenError) -> Stop {
    match e {
        OpenError::Refused(r) => refused(r.rule, r.message),
        OpenError::Io(e) => machine(e),
    }
}

fn not_recording(e: &crate::recording::Stop) -> Stop {
    if matches!(e, crate::recording::Stop::Beside(_)) {
        return super::beside(e);
    }
    eprintln!("kh-hostd: a folder was not opened, because recording has stopped: {e}");
    failed(
        "machine",
        "recording has stopped on this machine, so no folder opens",
    )
}

/// What the rules are at one moment.
struct Rules {
    section: Section,
    pins: BTreeMap<String, Option<Pin>>,
}

impl<N: Net> Service<N> {
    /// Everything that `kh folder` asks.
    pub(super) fn folder(
        &self,
        s: &mut UnixStream,
        account: &str,
        caller: &Caller,
        ask: Ask,
    ) -> Result<Say, Stop> {
        match ask.what {
            What::FolderList => Ok(Say::Folders {
                folders: self.keeper.list(account),
            }),
            What::FolderDone { id } => self.folder_done(s, account, caller.uid, id),
            What::Folder {
                path,
                write,
                minutes,
                include,
            } => {
                if !ask.files.is_empty() || include.len() > MAX_INCLUDED {
                    return Err(refused(
                        "bad_form",
                        "the request is not in the expected form",
                    ));
                }
                let w = Wanted {
                    id: new_id(FolderLoanId::from_parts).map_err(machine)?,
                    account: account.to_owned(),
                    path,
                    write,
                    minutes,
                    names: Names {
                        included: include,
                        ..Names::default()
                    },
                };
                self.folder_ask(s, caller, w, ask.reason)
            }
            _ => Err(refused("bad_form", "this isn't about a folder")),
        }
    }

    fn folder_done(
        &self,
        s: &mut UnixStream,
        account: &str,
        uid: u32,
        id: FolderLoanId,
    ) -> Result<Say, Stop> {
        if self.keeper.has(account, id) && self.keeper.ends_all(account, uid) {
            // Said first, because the caller ends too. It has asked for the end, so one that is gone changes nothing.
            let _ = self.say(s, &Say::EndsAll);
        }
        if !self.keeper.give_back(account, id) {
            return Err(refused("not_lent", "this account has no such folder now"));
        }
        let until = boot_secs() + DONE_TIME.as_secs();
        loop {
            match self.keeper.stuck(id) {
                None => return Ok(Say::GivenBack),
                Some(false) if boot_secs() < until && !hung_up(s) => {
                    std::thread::sleep(Duration::from_millis(200));
                }
                Some(_) => {
                    return Err(failed(
                        "machine",
                        "the folder isn't taken back wholly yet; the helper goes on by itself",
                    ));
                }
            }
        }
    }

    fn rules(&self, w: &mut Wanted) -> Result<Rules, Stop> {
        let (section, pins) = self
            .trust
            .with(|t| (t.section(), t.listed_folders()))
            .map_err(machine)?;
        w.names.more.clone_from(&section.leave_out);
        Ok(Rules { section, pins })
    }

    fn folder_doc(&self, caller: &Caller, w: &mut Wanted) -> Result<(FolderDoc, Who), Stop> {
        let who = self.check_account(&w.account, caller)?;
        let r = self.rules(w)?;
        let nonce = hex(&random::<32>().map_err(machine)?);
        let doc = self
            .keeper
            .look(&r.section, &who, &r.pins, w, nonce)
            .map_err(open_stop)?;
        Ok((doc, who))
    }

    fn folder_ask(
        &self,
        s: &mut UnixStream,
        caller: &Caller,
        mut w: Wanted,
        reason: String,
    ) -> Result<Say, Stop> {
        // So that the owner isn't asked in vain. The check that counts comes right before it opens.
        self.recording.last().map_err(|e| not_recording(&e))?;
        self.refresh()
            .map_err(|_| failed("keyholder", "Keyholder can't be reached"))?;
        let id = w.id;
        let (doc, who) = match self.folder_doc(caller, &mut w) {
            Ok(d) => d,
            Err(stop) => {
                if let Stop(Say::Refused { rule, .. }) = &stop {
                    self.net.call(Call::FolderRefused {
                        id,
                        account: w.account,
                        path: shown(&w.path),
                        write: w.write,
                        reason,
                        rule: rule.clone(),
                    });
                }
                return Err(stop);
            }
        };
        let asked_at = boot_secs();
        let reply = self.net.call(Call::FolderAsk {
            folder: doc.text(),
            reason,
        });
        if !matches!(&reply, Reply::Folder { state, .. } if state == "pending") {
            return Err(keyholder_no(&reply));
        }
        if self.say(s, &Say::FolderWaiting { id }).is_err() {
            self.net.call(Call::FolderCancel { id });
            return Err(Stop(Say::Expired));
        }
        let (minutes, approval) = self.folder_wait(s, id, asked_at)?;
        self.folder_open(s, &who, &mut w, doc, asked_at, minutes, approval)
    }

    /// Waits for the owner. The agent hanging up calls the request off.
    fn folder_wait(
        &self,
        s: &UnixStream,
        id: FolderLoanId,
        asked_at: u64,
    ) -> Result<(u32, Approval), Stop> {
        loop {
            let waited = boot_secs().saturating_sub(asked_at);
            if hung_up(s) || waited >= (RUN_TTL + EXPIRY_GRACE).as_secs() {
                self.net.call(Call::FolderCancel { id });
                return Err(Stop(Say::Expired));
            }
            match self.net.call(Call::FolderWait {
                id,
                known: "wait".to_owned(),
                wait: true,
            }) {
                Reply::Folder {
                    state,
                    minutes,
                    proof,
                    ..
                } => match (state.as_str(), minutes, proof) {
                    ("pending", ..) => {}
                    ("approved", Some(minutes), Some(p)) => {
                        return Ok((
                            minutes,
                            Approval {
                                passkey: p.passkey,
                                nonce: p.nonce,
                                assertion: p.assertion,
                            },
                        ));
                    }
                    ("declined", ..) => return Err(Stop(Say::Declined)),
                    ("expired" | "cancelled", ..) => return Err(Stop(Say::Expired)),
                    _ => return Err(failed("keyholder", "Keyholder's answer makes no sense")),
                },
                Reply::Unreachable => std::thread::sleep(Duration::from_secs(1)),
                no => return Err(keyholder_no(&no)),
            }
        }
    }

    /// Every check again, and then it opens.
    #[allow(clippy::too_many_arguments)]
    fn folder_open(
        &self,
        s: &mut UnixStream,
        who: &Who,
        w: &mut Wanted,
        doc: FolderDoc,
        asked_at: u64,
        minutes: u32,
        a: Approval,
    ) -> Result<Say, Stop> {
        // Nobody would use it, and it can't be asked for again while it is open.
        if hung_up(s) || boot_secs().saturating_sub(asked_at) >= RUN_TTL.as_secs() {
            self.net.call(Call::FolderCancel { id: w.id });
            return Err(Stop(Say::Expired));
        }
        self.trust
            .with(|t: &mut Trust| t.check_folder(&doc, minutes, &a))
            .map_err(machine)?
            .map_err(|e| refused("approval_not_valid", e))?;
        let _ = self.say(s, &Say::Starting);
        let caller = Caller {
            uid: who.uid,
            gids: who.gids.clone(),
        };
        let who = self.check_account(&w.account, &caller)?;
        let r = self.rules(w)?;
        let mut no = None;
        let mut begin = || {
            self.folder_begin(w.id, &w.account).map_err(|stop| {
                no = Some(stop);
                OpenError::from(Error::from(ErrorKind::ConnectionAborted))
            })
        };
        let opened = self
            .keeper
            .open(&r.section, &who, &r.pins, w, doc, minutes, a, &mut begin);
        match opened {
            Ok(folder) => Ok(Say::Lent { folder }),
            Err(e) => Err(no.unwrap_or_else(|| open_stop(e))),
        }
    }

    /// The last checks, and Keyholder's record of the start.
    fn folder_begin(&self, id: FolderLoanId, account: &str) -> Result<(), Stop> {
        self.recording
            .ready(account)
            .map_err(|e| not_recording(&e))?;
        // Keyholder starts nothing for a machine that it hasn't heard this from lately.
        let accepted = self.trust.with(|t| t.accepted_serial()).map_err(machine)?;
        self.net
            .call(status(accepted, &self.records, Some(Recording::On), None));
        match self.net.call(Call::FolderStart { id }) {
            Reply::Done => Ok(()),
            no => Err(keyholder_no(&no)),
        }
    }
}
