//! Whether a new ceiling only takes access away. Such a change applies at once; anything else
//! needs the `identity.ceiling` passkey step-up.

use std::collections::HashMap;

use kh_core::ceiling::{Ceiling, Hours, MINUTES_PER_DAY, Scope};
use kh_core::id::{FolderId, KeyId};
use kh_core::model::Terms;

/// True when `to` allows nothing that `was` did not: every limit is the same or tighter, and
/// every key it may ask for was already allowed. `folder_of` gives each key's folder now.
#[must_use]
pub fn no_looser(
    was: &Ceiling,
    to: &Ceiling,
    folder_of: &HashMap<KeyId, Option<FolderId>>,
) -> bool {
    // Every field named, with no `..`: a field added to Ceiling or Scope must be judged here
    // before this compiles, rather than being taken as "not looser".
    let Ceiling {
        max_terms: was_terms,
        max_open_loans: was_open,
        scope: Scope {
            folders: was_folders,
            keys: was_keys,
        },
        max_tier: was_tier,
        new_key_kinds: was_kinds,
        allow_ssh: was_ssh,
        allow_admin: was_admin,
        hours: was_hours,
        max_requests_per_hour: was_requests,
        max_refusals_per_hour: was_refusals,
    } = was;
    let Ceiling {
        max_terms: to_terms,
        max_open_loans: to_open,
        scope: Scope {
            folders: to_folders,
            keys: to_keys,
        },
        max_tier: to_tier,
        new_key_kinds: to_kinds,
        allow_ssh: to_ssh,
        allow_admin: to_admin,
        hours: to_hours,
        max_requests_per_hour: to_requests,
        max_refusals_per_hour: to_refusals,
    } = to;
    let Terms {
        duration_secs: was_secs,
        uses: was_uses,
    } = *was_terms;
    let Terms {
        duration_secs: to_secs,
        uses: to_uses,
    } = *to_terms;
    let keys = to_keys.iter().all(|k| {
        was_keys.contains(k)
            || folder_of
                .get(k)
                .copied()
                .flatten()
                .is_some_and(|f| was_folders.contains(&f))
    });
    to_secs <= was_secs
        && to_uses <= was_uses
        && to_open <= was_open
        && to_folders.is_subset(was_folders)
        && keys
        && to_tier <= was_tier
        && to_kinds.is_subset(was_kinds)
        && (!*to_ssh || *was_ssh)
        && (!*to_admin || *was_admin)
        && hours_within(*was_hours, *to_hours)
        && rate_within(*was_requests, *to_requests)
        && rate_within(*was_refusals, *to_refusals)
}

/// An hourly limit is the same or tighter. `None` leaves only the server's own limit, so clearing
/// one is looser.
fn rate_within(was: Option<u32>, to: Option<u32>) -> bool {
    match (was, to) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(was), Some(to)) => to <= was,
    }
}

/// Every minute `to` allows, `was` allowed. `None` and an all-day window both allow every minute.
fn hours_within(was: Option<Hours>, to: Option<Hours>) -> bool {
    let Some(was) = was else {
        return true;
    };
    let allowed = |h: Option<Hours>, m: u16| h.is_none_or(|h| h.contains(m));
    (0..MINUTES_PER_DAY).all(|m| !allowed(to, m) || was.contains(m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kh_core::model::{ExposureTier, KeyKind};

    type Change = Box<dyn Fn(&mut Ceiling)>;

    fn open() -> Ceiling {
        let mut c = Ceiling::closed();
        c.max_terms = Terms {
            duration_secs: 4 * 3600,
            uses: 10,
        };
        c.max_open_loans = 2;
        c.max_tier = ExposureTier::Minted;
        c.new_key_kinds.insert(KeyKind::ApiKey);
        c.hours = Hours::new(8 * 60, 23 * 60);
        c.max_requests_per_hour = Some(100);
        c.max_refusals_per_hour = Some(10);
        c
    }

    fn fid(n: u8) -> FolderId {
        FolderId::parse(&format!("f_{n:0>26}")).unwrap()
    }

    fn kid(n: u8) -> KeyId {
        KeyId::parse(&format!("k_{n:0>26}")).unwrap()
    }

    #[test]
    fn same_is_not_looser() {
        assert!(no_looser(&open(), &open(), &HashMap::new()));
    }

    #[test]
    fn each_limit_raised_is_looser() {
        let was = open();
        let none = HashMap::new();
        let raise: Vec<Change> = vec![
            Box::new(|c| c.max_terms.duration_secs += 60),
            Box::new(|c| c.max_terms.uses += 1),
            Box::new(|c| c.max_open_loans += 1),
            Box::new(|c| c.max_tier = ExposureTier::Exposed),
            Box::new(|c| {
                c.new_key_kinds.insert(KeyKind::Password);
            }),
            Box::new(|c| c.allow_ssh = true),
            Box::new(|c| c.allow_admin = true),
            Box::new(|c| c.hours = None),
            Box::new(|c| c.max_requests_per_hour = Some(101)),
            Box::new(|c| c.max_requests_per_hour = None),
            Box::new(|c| c.max_refusals_per_hour = Some(11)),
            Box::new(|c| c.max_refusals_per_hour = None),
            Box::new(|c| c.hours = Hours::new(7 * 60, 23 * 60)),
            Box::new(|c| c.hours = Hours::new(9 * 60, 9 * 60)),
            Box::new(|c| {
                c.scope.folders.insert(fid(1));
            }),
            Box::new(|c| {
                c.scope.keys.insert(kid(1));
            }),
        ];
        for (i, f) in raise.iter().enumerate() {
            let mut to = was.clone();
            f(&mut to);
            assert!(
                !no_looser(&was, &to, &none),
                "change {i} should need a passkey"
            );
        }
    }

    #[test]
    fn each_limit_lowered_is_not_looser() {
        let mut was = open();
        was.allow_ssh = true;
        was.scope.folders.insert(fid(1));
        was.scope.keys.insert(kid(2));
        let none = HashMap::new();
        let lower: Vec<Change> = vec![
            Box::new(|c| c.max_terms.duration_secs = 60),
            Box::new(|c| c.max_terms.uses = 1),
            Box::new(|c| c.max_open_loans = 0),
            Box::new(|c| c.max_tier = ExposureTier::Brokered),
            Box::new(|c| c.new_key_kinds.clear()),
            Box::new(|c| c.allow_ssh = false),
            Box::new(|c| c.max_requests_per_hour = Some(1)),
            Box::new(|c| c.max_refusals_per_hour = Some(0)),
            Box::new(|c| c.hours = Hours::new(9 * 60, 17 * 60)),
            Box::new(|c| {
                c.scope.folders.clear();
            }),
            Box::new(|c| {
                c.scope.keys.clear();
            }),
        ];
        for (i, f) in lower.iter().enumerate() {
            let mut to = was.clone();
            f(&mut to);
            assert!(
                no_looser(&was, &to, &none),
                "change {i} should apply at once"
            );
        }
    }

    #[test]
    fn a_key_in_an_allowed_folder_is_not_looser() {
        let mut was = open();
        was.scope.folders.insert(fid(1));
        let mut to = was.clone();
        to.scope.folders.clear();
        to.scope.keys.insert(kid(3));
        let mut folder_of = HashMap::new();
        folder_of.insert(kid(3), Some(fid(1)));
        assert!(no_looser(&was, &to, &folder_of));
        folder_of.insert(kid(3), Some(fid(2)));
        assert!(!no_looser(&was, &to, &folder_of));
        folder_of.insert(kid(3), None);
        assert!(!no_looser(&was, &to, &folder_of));
    }

    #[test]
    fn hours_across_midnight() {
        let mut was = open();
        was.hours = Hours::new(22 * 60, 6 * 60);
        let mut to = was.clone();
        to.hours = Hours::new(23 * 60, 5 * 60);
        assert!(no_looser(&was, &to, &HashMap::new()));
        to.hours = Hours::new(21 * 60, 5 * 60);
        assert!(!no_looser(&was, &to, &HashMap::new()));
        let mut any = was.clone();
        any.hours = None;
        assert!(no_looser(&any, &was, &HashMap::new()));
    }
}
