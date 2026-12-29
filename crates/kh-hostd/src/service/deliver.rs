//! From an agent's request for a delivery until the value is there, or from the owner's, who wants one again after its key
//! changed. What comes after is [`Deliveries`]'s.
//!
//! [`Deliveries`]: crate::deliver::keeper::Deliveries

use super::{
    Caller, EXPIRY_GRACE, Net, RUN_TTL, Service, Stop, boot_secs, failed, hung_up, keyholder_no,
    machine, new_id, refused,
};
use crate::deliver::keeper::Tap;
use crate::folders::survey::Refusal;
use crate::records::Approval;
use crate::wire::{Call, Reply};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kh_core::id::DeliveryId;
use kh_core::root::delivery::DeliveryDoc;
use kh_core::root::shown::shown;
use kh_core::root::talk::{Ask, Delivered, Say};
use kh_seal::OneTimeKey;
use std::io;
use std::os::unix::net::UnixStream;
use std::time::Duration;

/// Who wants a value delivered.
struct Wanted<'a> {
    account: &'a str,
    /// As whom the account is checked.
    caller: &'a Caller,
    /// The delivery's name in the rules.
    name: &'a str,
    /// The agent's.
    reason: &'a str,
    /// The delivery that the owner wants again, if this is not an agent's request.
    renews: Option<DeliveryId>,
}

/// A request that waits for the owner.
struct Waits {
    doc: DeliveryDoc,
    broker: String,
    /// Only ever in this request's memory.
    key: OneTimeKey,
    asked_at: u64,
}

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
        caller: &Caller,
        name: &str,
        ask: &Ask,
    ) -> Result<Say, Stop> {
        if !ask.files.is_empty() {
            return Err(refused(
                "bad_form",
                "the request is not in the expected form",
            ));
        }
        let w = Wanted {
            account,
            caller,
            name,
            reason: &ask.reason,
            renews: None,
        };
        let waits = self.delivery_ask(&w)?;
        let id = waits.doc.id;
        if self.say(s, &Say::DeliveryWaiting { id }).is_err() {
            self.net.call(Call::DeliveryCancel { id });
            return Err(Stop(Say::Expired));
        }
        let tap = self.delivery_wait(&waits, false, &|| hung_up(s))?;
        let _ = self.say(s, &Say::Starting);
        let delivery = self.delivery_write(&w, waits, tap)?;
        Ok(Say::Delivered {
            delivery: delivery.into(),
        })
    }

    /// Delivers a key's new value in the place of `id`, for the owner, who changed the key. The machine looks at the service
    /// again and waits for a new signature. The old value stays until then, and also if this doesn't work,
    /// unless it fails in the middle of writing.
    pub fn deliver_again(&self, id: DeliveryId) {
        let Some((_held, old)) = self.deliveries.renewing(id) else {
            return;
        };
        // No agent is there to be looked at, so its account has to pass by itself.
        let caller = Caller {
            uid: old.uid,
            gids: Vec::new(),
        };
        let w = Wanted {
            account: &old.account,
            caller: &caller,
            name: &old.delivery,
            reason: "",
            renews: Some(id),
        };
        let r = self.delivery_ask(&w).and_then(|waits| {
            let tap = self.delivery_wait(&waits, true, &|| false)?;
            self.delivery_write(&w, waits, tap)
        });
        match r {
            Ok(d) => eprintln!(
                "kh-hostd: {} was delivered again, with its new value",
                d.name
            ),
            Err(Stop(say)) => eprintln!(
                "kh-hostd: {} wasn't delivered again: {}",
                old.delivery,
                match say {
                    Say::Refused { message, .. } | Say::Failed { message, .. } => message,
                    Say::Declined => "the owner declined".to_owned(),
                    _ => "nobody answered in time".to_owned(),
                }
            ),
        }
    }

    /// Looks at the service, writes the document and passes it on.
    fn delivery_ask(&self, w: &Wanted<'_>) -> Result<Waits, Stop> {
        let hint = self
            .refresh()
            .map_err(|_| failed("keyholder", "Keyholder can't be reached"))?;
        let id = new_id(DeliveryId::from_parts).map_err(machine)?;
        let key = OneTimeKey::generate();
        let lent = self.lent_folders().map_err(machine)?;
        let written = self.check_account(w.account, w.caller).and_then(|_| {
            self.recording.apart().map_err(|e| super::beside(&e))?;
            let broker = self.broker(hint.as_deref())?;
            let doc = self
                .deliveries
                .write_doc(&self.trust, &lent, (id, w.account), w.name, &key)
                .map_err(stop)?;
            Ok((doc, broker))
        });
        let (doc, broker) = match written {
            Ok(d) => d,
            Err(stop) => {
                if let Stop(Say::Refused { rule, .. }) = &stop {
                    self.net.call(Call::DeliveryRefused {
                        id,
                        account: w.account.to_owned(),
                        delivery: w.name.to_owned(),
                        reason: w.reason.to_owned(),
                        rule: rule.clone(),
                        renews: w.renews,
                    });
                }
                return Err(stop);
            }
        };
        let asked_at = boot_secs();
        let reply = self.net.call(Call::DeliveryAsk {
            delivery: doc.text(),
            reason: w.reason.to_owned(),
            renews: w.renews,
        });
        let Reply::Delivery { state, .. } = &reply else {
            return Err(keyholder_no(&reply));
        };
        if state != "pending" {
            return Err(keyholder_no(&Reply::No {
                code: "refused".to_owned(),
            }));
        }
        Ok(Waits {
            doc,
            broker,
            key,
            asked_at,
        })
    }

    /// Fetches the value and writes it, once the owner has signed.
    fn delivery_write(&self, w: &Wanted<'_>, waits: Waits, tap: Tap) -> Result<Delivered, Stop> {
        let Waits {
            doc,
            broker,
            key,
            asked_at,
        } = waits;
        let id = doc.id;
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
        self.check_account(w.account, w.caller)?;
        self.recording.apart().map_err(|e| super::beside(&e))?;
        let lent = self.lent_folders().map_err(machine)?;
        self.deliveries
            .deliver(&self.trust, &lent, doc, tap, key, &mut fetch)
            .map_err(stop)
    }

    /// Waits for the owner. The agent hanging up calls the request off.
    fn delivery_wait(
        &self,
        waits: &Waits,
        again: bool,
        given_up: &dyn Fn() -> bool,
    ) -> Result<Tap, Stop> {
        let id = waits.doc.id;
        loop {
            let waited = boot_secs().saturating_sub(waits.asked_at);
            if given_up() || waited >= (RUN_TTL + EXPIRY_GRACE).as_secs() {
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
                        // One signature may cover several, but never an agent's request.
                        let list = again.then(|| p.term("deliveries").unwrap_or_default());
                        let approval = Approval {
                            passkey: p.passkey,
                            nonce: p.nonce,
                            assertion: p.assertion,
                        };
                        return Ok(Tap { approval, list });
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
