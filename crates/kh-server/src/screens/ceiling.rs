//! Whether a new ceiling only takes access away. Such a change applies at once; anything else
//! needs the `identity.ceiling` passkey step-up.

use std::collections::HashMap;

use kh_core::ceiling::{Ceiling, Hours, MINUTES_PER_DAY};
use kh_core::id::{FolderId, KeyId};

/// True when `to` allows nothing that `was` did not: every limit is the same or tighter, and
/// every key it may ask for was already allowed. `folder_of` gives each key's folder now.
#[must_use]
pub fn no_looser(
    was: &Ceiling,
    to: &Ceiling,
    folder_of: &HashMap<KeyId, Option<FolderId>>,
) -> bool {
    let terms = to.max_terms.duration_secs <= was.max_terms.duration_secs
        && to.max_terms.uses <= was.max_terms.uses;
    let folders = to.scope.folders.is_subset(&was.scope.folders);
    let keys = to.scope.keys.iter().all(|k| {
        was.scope.keys.contains(k)
            || folder_of
                .get(k)
                .copied()
                .flatten()
                .is_some_and(|f| was.scope.folders.contains(&f))
    });
    terms
        && to.max_open_loans <= was.max_open_loans
        && folders
        && keys
        && to.max_tier <= was.max_tier
        && to.new_key_kinds.is_subset(&was.new_key_kinds)
        && (!to.allow_ssh || was.allow_ssh)
        && (!to.allow_admin || was.allow_admin)
        && hours_within(was.hours, to.hours)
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
    use kh_core::model::{ExposureTier, KeyKind, Terms};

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
