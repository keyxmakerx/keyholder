//! The ceiling check: never panics, and anything it allows is inside every
//! limit of the ceiling.
#![no_main]

use arbitrary::Arbitrary;
use kh_core::ceiling::{Ask, Asked, Ceiling, Hours, KeyFacts, Scope, Verdict, check, trips_canary};
use kh_core::id::{FolderId, KeyId};
use kh_core::model::{ExposureTier, KeyKind, Terms};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct Input {
    max_secs: u32,
    max_uses: u32,
    max_open: u32,
    scope_keys: Vec<u8>,
    scope_folders: Vec<u8>,
    max_tier: u8,
    new_kinds: Vec<u8>,
    allow_ssh: bool,
    allow_admin: bool,
    hours: Option<(u16, u16)>,
    existing: Option<Option<(u8, Option<u8>, u8, u8, bool, bool)>>,
    new_kind: u8,
    secs: u32,
    uses: u32,
    open: u32,
    minute: u16,
}

fn tier(b: u8) -> ExposureTier {
    ExposureTier::ALL[usize::from(b) % ExposureTier::ALL.len()]
}
fn kind(b: u8) -> KeyKind {
    KeyKind::ALL[usize::from(b) % KeyKind::ALL.len()]
}
fn key(b: u8) -> KeyId {
    KeyId::from_parts(1, [b; 10]).unwrap_or_else(|| unreachable!())
}
fn folder(b: u8) -> FolderId {
    FolderId::from_parts(1, [b; 10]).unwrap_or_else(|| unreachable!())
}

fuzz_target!(|i: Input| {
    let ceiling = Ceiling {
        max_terms: Terms {
            duration_secs: i.max_secs,
            uses: i.max_uses,
        },
        max_open_loans: i.max_open,
        scope: Scope {
            keys: i.scope_keys.iter().map(|&b| key(b)).collect(),
            folders: i.scope_folders.iter().map(|&b| folder(b)).collect(),
        },
        max_tier: tier(i.max_tier),
        new_key_kinds: i.new_kinds.iter().map(|&b| kind(b)).collect(),
        allow_ssh: i.allow_ssh,
        allow_admin: i.allow_admin,
        hours: i.hours.and_then(|(s, e)| Hours::new(s, e)),
        // The broker applies these. This check does not read them.
        max_requests_per_hour: None,
        max_refusals_per_hour: None,
    };
    let asked = match i.existing {
        Some(k) => Asked::Existing(k.map(|(id, f, k, t, admin, canary)| KeyFacts {
            id: key(id),
            folder: f.map(folder),
            kind: kind(k),
            tier: tier(t),
            admin,
            canary,
        })),
        None => Asked::New(kind(i.new_kind)),
    };
    let ask = Ask {
        asked,
        terms: Terms {
            duration_secs: i.secs,
            uses: i.uses,
        },
        open_loans: i.open,
        minute_of_day: i.minute,
    };
    let verdict = check(&ceiling, &ask);
    // Asking for a canary always trips, whatever the ceiling says.
    assert_eq!(verdict == Verdict::CanaryTripped, trips_canary(&ask.asked));
    if verdict.is_allowed() {
        assert!(ask.terms.within(ceiling.max_terms));
        assert!(ask.open_loans < ceiling.max_open_loans);
        if let Some(h) = ceiling.hours {
            assert!(h.contains(ask.minute_of_day));
        }
        match ask.asked {
            Asked::Existing(None) => panic!("a missing key was allowed"),
            Asked::Existing(Some(k)) => {
                assert!(!k.canary);
                assert!(ceiling.scope.allows(k.id, k.folder));
                assert!(k.tier <= ceiling.max_tier);
                assert!(ceiling.allow_admin || !k.admin);
                assert!(ceiling.allow_ssh || k.kind != KeyKind::SshKey);
            }
            Asked::New(k) => {
                assert!(ceiling.new_key_kinds.contains(&k));
                assert!(ceiling.allow_ssh || k != KeyKind::SshKey);
            }
        }
    }
});
