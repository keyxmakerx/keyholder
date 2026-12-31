//! Thin helpers over the event chain in `kh-store` and the ids in `kh-core`.

pub use kh_core::{Actor, EventKind, PersonId};
pub use kh_store::{NewEvent, Store, StoreError, WriteTx};

use crate::util::random_bytes;

/// An event from a kind literal, an optional subject and a JSON object of details.
///
/// `data` must never hold a secret, a token, a setup code or a raw signed assertion.
pub fn ev(
    kind: &'static str,
    actor: Actor,
    subject: Option<String>,
    data: serde_json::Value,
) -> NewEvent {
    // Every kind is a literal checked by the tests below; an invalid one is a programming error.
    #[allow(clippy::expect_used)]
    let kind = EventKind::new(kind).expect("event kind literal is valid");
    let mut e = NewEvent::new(kind, actor);
    e.subject = subject;
    if let serde_json::Value::Object(map) = data {
        e.data = map;
    }
    e
}

/// A fresh person id.
pub fn new_person_id() -> PersonId {
    let ms = u64::try_from(kh_store::now_ms()).unwrap_or(0);
    loop {
        if let Some(id) = PersonId::from_parts(ms, random_bytes()) {
            return id;
        }
    }
}

/// Parses a stored person id.
pub fn parse_person(s: &str) -> Option<PersonId> {
    PersonId::parse(s).ok()
}

/// Every event kind this crate writes, so a typo fails a test rather than a request.
pub const KINDS: &[&str] = &[
    "activity.flooded",
    "activity.gap_seen",
    "activity.left_out_tried",
    "activity.recorded",
    "activity.refused",
    "activity.resumed",
    "activity.shown",
    "activity.stopped",
    "alerts.channel_added",
    "alerts.channel_removed",
    "alerts.channel_scope",
    "alerts.test_sent",
    "anchor.copy_lost",
    "anchor.mismatch",
    "anchor.reachable",
    "anchor.restarted",
    "anchor.unreachable",
    "auth.login",
    "auth.login_failed",
    "auth.logout",
    "auth.logout_everywhere",
    "auth.passkey_added",
    "auth.passkey_removed",
    "auth.pin_not_required",
    "auth.pin_required",
    "auth.step_up",
    "broker.wrong_loans",
    "identity.ceiling_lowered",
    "identity.ceiling_set",
    "identity.created",
    "recovery.code_created",
    "recovery.code_replaced",
    "recovery.owner_reset",
    "recovery.passkey_added",
    "recovery.refused",
    "recovery.used",
    "setup.code_issued",
    "setup.code_refused",
    "setup.code_used",
    "setup.completed",
    "setup.owner_created",
    "store.behind",
    "store.note_lost",
    "store.restored",
    "vault.drift",
    "vault.drift_acknowledged",
    "vault.initialized",
    "vault.keys_confirmed",
    "vault.laid_out",
    "vault.root_bounded",
    "vault.root_revoked",
    "vault.sealed",
    "vault.setup_failed",
    "vault.snapshot_failed",
    "vault.snapshot_taken",
    "vault.tokens_written",
    "vault.uninitialized",
    "vault.unreachable",
    "vault.unseal_refused",
    "vault.unseal_share",
    "vault.unsealed",
    "watch.connected",
    "watch.disconnected",
    "watch.expected",
    "watch.expected_ended",
    "watch.failed",
    "watch.found",
    "watch.reviewed",
    "watch.seen",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_is_valid() {
        for k in KINDS {
            assert!(EventKind::new(k).is_some(), "{k}");
        }
    }

    #[test]
    fn person_ids_round_trip() {
        let p = new_person_id();
        assert_eq!(parse_person(&p.to_string()), Some(p));
        assert!(parse_person(&p.to_string().to_ascii_uppercase()).is_none());
    }
}
