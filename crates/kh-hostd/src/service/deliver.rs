//! From an agent's request for a delivery until the value is there. What comes after is [`Deliveries`]'s.
//!
//! [`Deliveries`]: crate::deliver::keeper::Deliveries

use super::{
    EXPIRY_GRACE, Net, RUN_TTL, Service, Stop, boot_secs, failed, hung_up, keyholder_no, machine,
    new_id, refused,
};
use crate::folders::survey::Refusal;
use crate::records::Approval;
use crate::wire::{Call, Reply};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kh_core::id::DeliveryId;
use kh_core::root::shown::shown;
use kh_core::root::talk::{Ask, Say};
use kh_seal::OneTimeKey;
use std::io;
use std::os::unix::net::UnixStream;
use std::time::Duration;

fn stop(r: Refusal) -> Stop {
    refused(r.rule, r.message)
}

impl<N: Net> Service<N> {
    /// The folders that are lent now, to any AI.
    pub(crate) fn lent_folders(&self) -> io::Result<Vec<String>> {
        let accounts = self.trust.with(|t| t.accounts().clone())?;
        Ok(accounts
            .keys()
            .flat_map(|a| self.keeper.list(a))
            .map(|f| f.path)
            .collect())
    }

    /// Looks after the deliveries once. This has to happen about once a second.
    pub fn keep_deliveries(&self) {
        match self.lent_folders() {
            Ok(lent) => self.deliveries.tick(&self.trust, &lent),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("kh-hostd: the deliveries can't be looked at: {e}"),
        }
    }

    /// Where this machine's token may go for a value: the address that the owner accepted at the console, and only while
    /// Keyholder says the same.
    fn broker(&self, hint: Option<&str>) -> Result<String, Stop> {
        let pinned = self.trust.with(|t| t.broker().map(str::to_owned));
        let pinned = pinned.map_err(machine)?;
        match (pinned, hint) {
            (_, None) => Err(failed(
                "keyholder",
                "this Keyholder has no broker, so it can't deliver a value",
            )),
            (None, Some(_)) => Err(refused(
                "broker_not_accepted",
                "the owner hasn't accepted the broker's address on this machine yet: sudo kh-hostd trust broker",
            )),
            (Some(p), Some(h)) if p == h => Ok(p),
            (Some(p), Some(h)) => {
                eprintln!(
                    "kh-hostd: Keyholder says that its broker is at {}, and the owner accepted {p}. Nothing is fetched",
                    shown(h)
                );
                Err(refused(
                    "broker_changed",
                    "Keyholder names another broker than the owner accepted on this machine. If the owner moved it: \
                     sudo kh-hostd trust broker",
                ))
            }
        }
    }

    pub(super) fn delivery_list(&self, account: &str) -> Result<Say, Stop> {
        let deliveries = self
            .deliveries
            .list(&self.trust, account)
            .map_err(machine)?;
        Ok(Say::Deliveries { deliveries })
    }

    pub(super) fn delivery(
        &self,
        s: &mut UnixStream,
        account: &str,
        caller: &super::Caller,
        name: &str,
        ask: &Ask,
    ) -> Result<Say, Stop> {
        if !ask.files.is_empty() {
            return Err(refused(
                "bad_form",
                "the request is not in the expected form",
            ));
        }
        let hint = self
            .refresh()
            .map_err(|_| failed("keyholder", "Keyholder can't be reached"))?;
        let id = new_id(DeliveryId::from_parts).map_err(machine)?;
        // Only ever in this request's memory.
        let key = OneTimeKey::generate();
        let lent = self.lent_folders().map_err(machine)?;
        let mut broker = String::new();
        let written = self.check_account(account, caller).and_then(|_| {
            broker = self.broker(hint.as_deref())?;
            self.deliveries
                .write_doc(&self.trust, &lent, (id, account), name, &key)
                .map_err(stop)
        });
        let doc = match written {
            Ok(d) => d,
            Err(stop) => {
                if let Stop(Say::Refused { rule, .. }) = &stop {
                    self.net.call(Call::DeliveryRefused {
                        id,
                        account: account.to_owned(),
                        delivery: name.to_owned(),
                        reason: ask.reason.clone(),
                        rule: rule.clone(),
                    });
                }
                return Err(stop);
            }
        };
        let asked_at = boot_secs();
        let reply = self.net.call(Call::DeliveryAsk {
            delivery: doc.text(),
            reason: ask.reason.clone(),
        });
        let Reply::Delivery { state, .. } = &reply else {
            return Err(keyholder_no(&reply));
        };
        if state != "pending" {
            return Err(keyholder_no(&Reply::No {
                code: "refused".to_owned(),
            }));
        }
        if self.say(s, &Say::DeliveryWaiting { id }).is_err() {
            self.net.call(Call::DeliveryCancel { id });
            return Err(Stop(Say::Expired));
        }
        let approval = self.delivery_wait(s, id, asked_at)?;
        let _ = self.say(s, &Say::Starting);
        let mut fetch = || {
            // Keyholder counts the same time. This is for a Keyholder that doesn't.
            if boot_secs().saturating_sub(asked_at) >= RUN_TTL.as_secs() {
                return Err(Refusal::new("expired", "the approval came too late"));
            }
            let reply = self.net.call(Call::DeliveryFetch {
                id,
                broker: broker.clone(),
            });
            let no = |why: String| Refusal::new("fetch_failed", why);
            match reply {
                Reply::Sealed { sealed } => STANDARD
                    .decode(sealed)
                    .map_err(|_| no("the broker's answer makes no sense".to_owned())),
                Reply::No { code } => Err(no(format!(
                    "the broker didn't hand over the value ({code}). Ask again"
                ))),
                _ => Err(no("the broker can't be reached. Ask again".to_owned())),
            }
        };
        self.check_account(account, caller)?;
        let lent = self.lent_folders().map_err(machine)?;
        let delivery = self
            .deliveries
            .deliver(&self.trust, &lent, doc, approval, key, &mut fetch)
            .map_err(stop)?;
        Ok(Say::Delivered {
            delivery: delivery.into(),
        })
    }

    /// Waits for the owner. The agent hanging up calls the request off.
    fn delivery_wait(
        &self,
        s: &UnixStream,
        id: DeliveryId,
        asked_at: u64,
    ) -> Result<Approval, Stop> {
        loop {
            let waited = boot_secs().saturating_sub(asked_at);
            if hung_up(s) || waited >= (RUN_TTL + EXPIRY_GRACE).as_secs() {
                self.net.call(Call::DeliveryCancel { id });
                return Err(Stop(Say::Expired));
            }
            match self.net.call(Call::DeliveryWait { id }) {
                Reply::Delivery {
                    state,
                    order,
                    proof,
                    ..
                } => match (state.as_str(), order.as_str(), proof) {
                    ("pending", ..) => {}
                    // Everything is halted for now.
                    ("approved", "wait", ..) => {}
                    ("approved", "fetch", Some(p)) => {
                        let approval = Approval {
                            passkey: p.passkey,
                            nonce: p.nonce,
                            assertion: p.assertion,
                        };
                        return Ok(approval);
                    }
                    ("declined", ..) => return Err(Stop(Say::Declined)),
                    ("expired" | "cancelled", ..) | ("approved", "remove", ..) => {
                        return Err(Stop(Say::Expired));
                    }
                    _ => return Err(failed("keyholder", "Keyholder's answer makes no sense")),
                },
                Reply::Unreachable => std::thread::sleep(Duration::from_secs(1)),
                no => return Err(keyholder_no(&no)),
            }
        }
    }
}
