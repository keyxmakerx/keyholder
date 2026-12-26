//! `kh deliver`: ask this machine's helper to put the value of a key where a service finds it.
//!
//! As with `kh sudo`, this only asks. The value never comes here.

use crate::output;
use crate::sudo::{DECLINED, ENDED, EXPIRED, FAILED, REFUSED, follow};
use kh_core::root::talk::{Ask, Delivered, SOCKET, Say, What};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Asks for the delivery that the owner's rules have under this name.
#[must_use]
pub fn ask(name: &str, why: &str) -> Ask {
    Ask {
        reason: why.to_owned(),
        what: What::Delivery {
            name: name.to_owned(),
        },
        files: BTreeMap::new(),
    }
}

/// Asks what this account may have delivered.
#[must_use]
pub fn list() -> Ask {
    Ask {
        reason: String::new(),
        what: What::DeliveryList,
        files: BTreeMap::new(),
    }
}

/// Sends it and tells each step. What a program needs goes to standard output: where the service finds the value, or one
/// line for each delivery. Returns 0, or one of the codes of `kh sudo`.
pub fn run(ask: &Ask, socket: Option<PathBuf>, json: bool) -> i32 {
    let end = follow(ask, &socket.unwrap_or_else(|| SOCKET.into()), |say| {
        if !json {
            output::note(&format!("kh: {}", words(say)));
        }
    });
    if json {
        output::json(&serde_json::to_value(&end).unwrap_or_default());
        return exit_code(&end);
    }
    match &end {
        Say::Delivered { delivery } => {
            output::note(&format!("kh: {}", words(&end)));
            output::line(&output::clean(&delivery.place, 500));
        }
        Say::Deliveries { deliveries } if !deliveries.is_empty() => {
            for d in deliveries {
                output::line(&row(d));
            }
        }
        _ => output::note(&format!("kh: {}", words(&end))),
    }
    exit_code(&end)
}

fn row(d: &Delivered) -> String {
    format!(
        "{}  {} for {}, at {}{}  {}",
        output::clean(&d.name, 100),
        output::clean(&d.key_name, 200),
        output::clean(&d.service, 300),
        output::clean(&d.place, 500),
        if d.restart { ", restarts it" } else { "" },
        d.id.map_or("not delivered".to_owned(), |id| format!("delivered, {id}"))
    )
}

fn words(say: &Say) -> String {
    match say {
        Say::Received => "the root helper has the request".to_owned(),
        Say::DeliveryWaiting { id } => format!("{id} is waiting for the owner's approval"),
        Say::Starting => "approved, and fetching the value".to_owned(),
        Say::Delivered { delivery } => format!(
            "{} has {}. {}. It finds the value at:",
            output::clean(&delivery.service, 300),
            output::clean(&delivery.key_name, 200),
            if delivery.restart {
                "It restarts now if it was running"
            } else {
                "It wasn't restarted, so it may need that to see it"
            }
        ),
        Say::Deliveries { .. } => {
            "the owner's rules let this account ask for no delivery".to_owned()
        }
        Say::Refused { rule, message } => format!(
            "refused ({}): {}",
            output::clean(rule, 40),
            output::clean(message, 500)
        ),
        Say::Declined => "the owner declined".to_owned(),
        Say::Expired => "nobody approved it in time".to_owned(),
        Say::Failed { started: true, .. } => {
            "the root helper went away while it wrote the value. See: kh deliver list".to_owned()
        }
        Say::Failed { part, message, .. } => format!(
            "{} ({})",
            output::clean(message, 500),
            output::clean(part, 40)
        ),
        _ => "the root helper's answer makes no sense".to_owned(),
    }
}

const fn exit_code(end: &Say) -> i32 {
    match end {
        Say::Delivered { .. } | Say::Deliveries { .. } => 0,
        Say::Refused { .. } => REFUSED,
        Say::Declined => DECLINED,
        Say::Expired => EXPIRED,
        Say::Failed { started: false, .. } => FAILED,
        _ => ENDED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_end_is_told_apart() {
        let failed = |started| Say::Failed {
            part: "helper".to_owned(),
            message: String::new(),
            started,
        };
        let ends = [
            (Say::Deliveries { deliveries: vec![] }, 0),
            (Say::Declined, DECLINED),
            (Say::Expired, EXPIRED),
            (failed(false), FAILED),
            (failed(true), ENDED),
            // Only an answer about a delivery is one.
            (Say::GivenBack, ENDED),
        ];
        for (say, code) in ends {
            assert_eq!(exit_code(&say), code, "{say:?}");
        }
    }
}
