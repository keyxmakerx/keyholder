//! Ceilings: the most an AI identity may ever get. Spec 3 and 4.3.
//!
//! The ceiling is checked on the server before a request reaches a person, so
//! a refused request never becomes a card. It also limits the approver: an
//! approval above the ceiling is refused.
//!
//! A key the identity may not use is refused with the same rule whether or not
//! it exists, so the refusal tells an agent nothing about what is stored.

use crate::id::{FolderId, KeyId};
use crate::model::{ExposureTier, KeyKind, Terms};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// Minutes in a day.
pub const MINUTES_PER_DAY: u16 = 24 * 60;

/// Which keys an identity may ask for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    /// Every key in these folders.
    #[serde(default)]
    pub folders: BTreeSet<FolderId>,
    /// These keys, wherever they are.
    #[serde(default)]
    pub keys: BTreeSet<KeyId>,
}

impl Scope {
    /// Whether a key in `folder` with id `key` is inside the scope.
    #[must_use]
    pub fn allows(&self, key: KeyId, folder: Option<FolderId>) -> bool {
        self.keys.contains(&key) || folder.is_some_and(|f| self.folders.contains(&f))
    }
}

/// The hours in which an identity may ask, in the owner's local time.
///
/// `start == end` means all day. `start > end` wraps past midnight, so
/// 22:00 to 06:00 is `start = 1320, end = 360`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hours {
    /// First minute allowed, from midnight.
    pub start: u16,
    /// First minute no longer allowed, from midnight.
    pub end: u16,
}

impl Hours {
    /// A window; `None` if either end is past the end of the day.
    #[must_use]
    pub fn new(start: u16, end: u16) -> Option<Self> {
        (start < MINUTES_PER_DAY && end < MINUTES_PER_DAY).then_some(Self { start, end })
    }

    /// Whether `minute_of_day` is inside the window.
    #[must_use]
    pub fn contains(self, minute_of_day: u16) -> bool {
        let m = minute_of_day % MINUTES_PER_DAY;
        match self.start.cmp(&self.end) {
            std::cmp::Ordering::Equal => true,
            std::cmp::Ordering::Less => m >= self.start && m < self.end,
            std::cmp::Ordering::Greater => m >= self.start || m < self.end,
        }
    }
}

/// The most an identity may ever get.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ceiling {
    /// The longest loan, and the most uses in one loan.
    pub max_terms: Terms,
    /// The most loans open at once.
    pub max_open_loans: u32,
    /// Which existing keys it may ask for.
    pub scope: Scope,
    /// The most exposed tier it may be lent.
    pub max_tier: ExposureTier,
    /// Which kinds of new key it may ask for. Empty means none.
    #[serde(default)]
    pub new_key_kinds: BTreeSet<KeyKind>,
    /// Whether it may be lent SSH keys at all.
    pub allow_ssh: bool,
    /// Whether it may be lent keys marked as admin access.
    pub allow_admin: bool,
    /// When it may ask. `None` means any time.
    pub hours: Option<Hours>,
    /// The most requests one brokered loan may make in an hour before it pauses. `None` means
    /// the server's own limit, which this can lower but not raise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests_per_hour: Option<u32>,
    /// The same, for requests the key's destination refuses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_refusals_per_hour: Option<u32>,
}

impl Ceiling {
    /// A ceiling that allows nothing: no keys, no new keys, Brokered only,
    /// one use for one minute. New identities start here.
    #[must_use]
    pub fn closed() -> Self {
        Self {
            max_terms: Terms {
                duration_secs: 60,
                uses: 1,
            },
            max_open_loans: 0,
            scope: Scope::default(),
            max_tier: ExposureTier::Brokered,
            new_key_kinds: BTreeSet::new(),
            allow_ssh: false,
            allow_admin: false,
            hours: None,
            max_requests_per_hour: None,
            max_refusals_per_hour: None,
        }
    }
}

/// What the server knows about an existing key, for the ceiling check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyFacts {
    /// The key.
    pub id: KeyId,
    /// Its folder, if any.
    pub folder: Option<FolderId>,
    /// Its kind.
    pub kind: KeyKind,
    /// Its exposure tier.
    pub tier: ExposureTier,
    /// Whether it gives admin access.
    pub admin: bool,
    /// Whether it is a canary. Canaries are never in scope.
    pub canary: bool,
}

/// What is being asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    /// An existing key. `None` means the reference matched no key; it is
    /// refused exactly as a key outside the scope.
    Existing(Option<KeyFacts>),
    /// A key that doesn't exist yet, of this kind.
    New(KeyKind),
}

/// Everything the ceiling check looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ask {
    /// The key.
    pub asked: Asked,
    /// The terms asked for, or approved.
    pub terms: Terms,
    /// Loans the identity has open now.
    pub open_loans: u32,
    /// The owner's local time, in minutes from midnight.
    pub minute_of_day: u16,
}

/// The rule a request broke. The message names the rule and the limit, and
/// never says whether a key exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The key is outside the scope, is a canary, or does not exist.
    KeyNotAllowed,
    /// The key's tier is more exposed than the ceiling allows.
    TierTooExposed {
        /// The ceiling's tier.
        max: ExposureTier,
    },
    /// SSH keys are not allowed.
    SshNotAllowed,
    /// Admin keys are not allowed.
    AdminNotAllowed,
    /// This kind of new key is not allowed.
    NewKindNotAllowed {
        /// The kind asked for.
        kind: KeyKind,
    },
    /// The loan would last too long.
    TooLong {
        /// The ceiling, in seconds.
        max_secs: u32,
    },
    /// The loan would allow too many uses.
    TooManyUses {
        /// The ceiling.
        max: u32,
    },
    /// The identity has as many loans open as it may.
    TooManyOpenLoans {
        /// The ceiling.
        max: u32,
    },
    /// It is outside the hours the identity may ask.
    OutsideHours {
        /// The window.
        hours: Hours,
    },
}

impl Refusal {
    /// A stable name for the rule, for events and the API.
    #[must_use]
    pub const fn rule(self) -> &'static str {
        match self {
            Self::KeyNotAllowed => "key_not_allowed",
            Self::TierTooExposed { .. } => "tier_too_exposed",
            Self::SshNotAllowed => "ssh_not_allowed",
            Self::AdminNotAllowed => "admin_not_allowed",
            Self::NewKindNotAllowed { .. } => "new_kind_not_allowed",
            Self::TooLong { .. } => "too_long",
            Self::TooManyUses { .. } => "too_many_uses",
            Self::TooManyOpenLoans { .. } => "too_many_open_loans",
            Self::OutsideHours { .. } => "outside_hours",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::KeyNotAllowed => f.write_str("this identity may not ask for that key"),
            Self::TierTooExposed { max } => {
                write!(
                    f,
                    "this identity may only be lent keys up to the {max} tier"
                )
            }
            Self::SshNotAllowed => f.write_str("this identity may not be lent SSH keys"),
            Self::AdminNotAllowed => f.write_str("this identity may not be lent admin keys"),
            Self::NewKindNotAllowed { kind } => {
                write!(f, "this identity may not ask for a new {kind} key")
            }
            Self::TooLong { max_secs } => {
                write!(
                    f,
                    "a loan for this identity may last at most {max_secs} seconds"
                )
            }
            Self::TooManyUses { max } => {
                write!(f, "a loan for this identity may allow at most {max} uses")
            }
            Self::TooManyOpenLoans { max } => {
                write!(f, "this identity may have at most {max} loans open")
            }
            Self::OutsideHours { hours } => write!(
                f,
                "this identity may only ask between {:02}:{:02} and {:02}:{:02}",
                hours.start / 60,
                hours.start % 60,
                hours.end / 60,
                hours.end % 60
            ),
        }
    }
}

impl std::error::Error for Refusal {}

/// The answer to a ceiling check.
///
/// A canary is refused to the agent exactly as a key it may not use, but the
/// server must also take back every loan, cancel every request and pause the
/// identity (spec 4.2). That is its own variant so a caller cannot handle the
/// refusal and forget the trip.
#[must_use = "a canary trip must take everything back and pause the identity"]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Inside the ceiling.
    Allowed,
    /// Refused for this rule.
    Refused(Refusal),
    /// The request named a canary. Refuse it to the agent as
    /// [`Refusal::KeyNotAllowed`], then take everything back and pause the
    /// identity.
    CanaryTripped,
}

impl Verdict {
    /// What the agent is told: `None` if allowed. A canary trip reads exactly
    /// like a key the identity may not use.
    #[must_use]
    pub fn agent_refusal(self) -> Option<Refusal> {
        match self {
            Self::Allowed => None,
            Self::Refused(r) => Some(r),
            Self::CanaryTripped => Some(Refusal::KeyNotAllowed),
        }
    }

    /// Whether the ask is inside the ceiling.
    #[must_use]
    pub fn is_allowed(self) -> bool {
        self == Self::Allowed
    }
}

/// Whether asking for this trips a canary, whatever the ceiling says. A
/// canary outside the identity's scope still trips: asking for it at all is
/// the signal.
#[must_use]
pub fn trips_canary(asked: &Asked) -> bool {
    matches!(asked, Asked::Existing(Some(k)) if k.canary)
}

/// Checks a request, or an approval, against a ceiling.
///
/// A canary is checked first, before any other rule. Then the key, so a key
/// that may not be asked for is refused before anything about its terms is
/// said.
pub fn check(ceiling: &Ceiling, ask: &Ask) -> Verdict {
    if trips_canary(&ask.asked) {
        return Verdict::CanaryTripped;
    }
    match check_rules(ceiling, ask) {
        Ok(()) => Verdict::Allowed,
        Err(r) => Verdict::Refused(r),
    }
}

fn check_rules(ceiling: &Ceiling, ask: &Ask) -> Result<(), Refusal> {
    match ask.asked {
        Asked::Existing(None) => return Err(Refusal::KeyNotAllowed),
        Asked::Existing(Some(k)) => {
            if k.canary || !ceiling.scope.allows(k.id, k.folder) {
                return Err(Refusal::KeyNotAllowed);
            }
            if k.tier > ceiling.max_tier {
                return Err(Refusal::TierTooExposed {
                    max: ceiling.max_tier,
                });
            }
            if k.kind == KeyKind::SshKey && !ceiling.allow_ssh {
                return Err(Refusal::SshNotAllowed);
            }
            if k.admin && !ceiling.allow_admin {
                return Err(Refusal::AdminNotAllowed);
            }
        }
        Asked::New(kind) => {
            if !ceiling.new_key_kinds.contains(&kind) {
                return Err(Refusal::NewKindNotAllowed { kind });
            }
            if kind == KeyKind::SshKey && !ceiling.allow_ssh {
                return Err(Refusal::SshNotAllowed);
            }
        }
    }
    if let Some(hours) = ceiling.hours
        && !hours.contains(ask.minute_of_day)
    {
        return Err(Refusal::OutsideHours { hours });
    }
    if ask.terms.duration_secs > ceiling.max_terms.duration_secs {
        return Err(Refusal::TooLong {
            max_secs: ceiling.max_terms.duration_secs,
        });
    }
    if ask.terms.uses > ceiling.max_terms.uses {
        return Err(Refusal::TooManyUses {
            max: ceiling.max_terms.uses,
        });
    }
    if ask.open_loans >= ceiling.max_open_loans {
        return Err(Refusal::TooManyOpenLoans {
            max: ceiling.max_open_loans,
        });
    }
    Ok(())
}

/// Why an approver's terms were refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalError {
    /// The approver tried to give more than was asked for.
    AboveRequest,
    /// The terms break the ceiling.
    Ceiling(Refusal),
    /// The key is a canary: take everything back and pause the identity.
    CanaryTripped,
}

impl fmt::Display for ApprovalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AboveRequest => {
                f.write_str("an approval may lower the terms but never raise them")
            }
            Self::Ceiling(r) => r.fmt(f),
            Self::CanaryTripped => Refusal::KeyNotAllowed.fmt(f),
        }
    }
}

impl std::error::Error for ApprovalError {}

/// Checks the terms an approver chose. They may lower the request's terms but
/// never raise them, and the ceiling is checked again with the facts as they
/// are now, since the ceiling or the open loans may have changed.
///
/// # Errors
///
/// Returns why the approval is refused.
pub fn check_approval(
    ceiling: &Ceiling,
    requested: Terms,
    approved: &Ask,
) -> Result<(), ApprovalError> {
    if !approved.terms.within(requested) {
        return Err(ApprovalError::AboveRequest);
    }
    match check(ceiling, approved) {
        Verdict::Allowed => Ok(()),
        Verdict::Refused(r) => Err(ApprovalError::Ceiling(r)),
        Verdict::CanaryTripped => Err(ApprovalError::CanaryTripped),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> KeyId {
        KeyId::from_parts(1, [n; 10]).unwrap()
    }
    fn folder(n: u8) -> FolderId {
        FolderId::from_parts(1, [n; 10]).unwrap()
    }

    fn facts(id: KeyId) -> KeyFacts {
        KeyFacts {
            id,
            folder: Some(folder(1)),
            kind: KeyKind::ApiKey,
            tier: ExposureTier::Exposed,
            admin: false,
            canary: false,
        }
    }

    fn ceiling() -> Ceiling {
        Ceiling {
            max_terms: Terms {
                duration_secs: 7200,
                uses: 5,
            },
            max_open_loans: 2,
            scope: Scope {
                folders: [folder(1)].into(),
                keys: [key(9)].into(),
            },
            max_tier: ExposureTier::Exposed,
            new_key_kinds: [KeyKind::ApiKey].into(),
            allow_ssh: false,
            allow_admin: false,
            hours: None,
            max_requests_per_hour: None,
            max_refusals_per_hour: None,
        }
    }

    fn ask(asked: Asked) -> Ask {
        Ask {
            asked,
            terms: Terms {
                duration_secs: 3600,
                uses: 3,
            },
            open_loans: 0,
            minute_of_day: 600,
        }
    }

    #[test]
    fn allows_inside_the_ceiling() {
        assert_eq!(
            check(&ceiling(), &ask(Asked::Existing(Some(facts(key(1)))))),
            Verdict::Allowed
        );
        let mut by_key = facts(key(9));
        by_key.folder = None;
        assert_eq!(
            check(&ceiling(), &ask(Asked::Existing(Some(by_key)))),
            Verdict::Allowed
        );
        assert_eq!(
            check(&ceiling(), &ask(Asked::New(KeyKind::ApiKey))),
            Verdict::Allowed
        );
    }

    #[test]
    fn missing_and_out_of_scope_look_the_same() {
        let missing = check(&ceiling(), &ask(Asked::Existing(None)));
        let mut other = facts(key(2));
        other.folder = Some(folder(2));
        let outside = check(&ceiling(), &ask(Asked::Existing(Some(other))));
        assert_eq!(missing, Verdict::Refused(Refusal::KeyNotAllowed));
        assert_eq!(missing, outside);
        assert_eq!(missing.agent_refusal(), outside.agent_refusal());
    }

    #[test]
    fn canaries_trip_in_or_out_of_scope() {
        let mut inside = facts(key(1));
        inside.canary = true;
        let mut outside = facts(key(2));
        outside.folder = Some(folder(2));
        outside.canary = true;
        let missing = check(&ceiling(), &ask(Asked::Existing(None)));
        for k in [inside, outside] {
            let asked = Asked::Existing(Some(k));
            assert!(trips_canary(&asked));
            let v = check(&ceiling(), &ask(asked));
            assert_eq!(v, Verdict::CanaryTripped);
            // The agent sees exactly what a missing key gets.
            assert_eq!(v.agent_refusal(), missing.agent_refusal());
            // Even under a ceiling that allows nothing, outside its hours.
            let mut c = Ceiling::closed();
            c.hours = Hours::new(0, 1);
            assert_eq!(check(&c, &ask(asked)), Verdict::CanaryTripped);
        }
        assert!(!trips_canary(&Asked::Existing(None)));
        assert!(!trips_canary(&Asked::New(KeyKind::ApiKey)));
        let mut a = ask(Asked::Existing(Some(inside)));
        a.terms = Terms {
            duration_secs: 60,
            uses: 1,
        };
        assert_eq!(
            check_approval(
                &ceiling(),
                Terms {
                    duration_secs: 60,
                    uses: 1
                },
                &a
            ),
            Err(ApprovalError::CanaryTripped)
        );
    }

    #[test]
    fn key_rules() {
        let mut c = ceiling();
        c.max_tier = ExposureTier::Minted;
        assert_eq!(
            check(&c, &ask(Asked::Existing(Some(facts(key(1)))))),
            Verdict::Refused(Refusal::TierTooExposed {
                max: ExposureTier::Minted
            })
        );
        let mut ssh = facts(key(1));
        ssh.kind = KeyKind::SshKey;
        assert_eq!(
            check(&ceiling(), &ask(Asked::Existing(Some(ssh)))),
            Verdict::Refused(Refusal::SshNotAllowed)
        );
        let mut admin = facts(key(1));
        admin.admin = true;
        assert_eq!(
            check(&ceiling(), &ask(Asked::Existing(Some(admin)))),
            Verdict::Refused(Refusal::AdminNotAllowed)
        );
        assert_eq!(
            check(&ceiling(), &ask(Asked::New(KeyKind::Password))),
            Verdict::Refused(Refusal::NewKindNotAllowed {
                kind: KeyKind::Password
            })
        );
    }

    #[test]
    fn term_rules() {
        let c = ceiling();
        let mut a = ask(Asked::Existing(Some(facts(key(1)))));
        a.terms.duration_secs = 7201;
        assert_eq!(
            check(&c, &a),
            Verdict::Refused(Refusal::TooLong { max_secs: 7200 })
        );
        a.terms.duration_secs = 7200;
        a.terms.uses = 6;
        assert_eq!(
            check(&c, &a),
            Verdict::Refused(Refusal::TooManyUses { max: 5 })
        );
        a.terms.uses = 5;
        a.open_loans = 2;
        assert_eq!(
            check(&c, &a),
            Verdict::Refused(Refusal::TooManyOpenLoans { max: 2 })
        );
    }

    #[test]
    fn hours_wrap() {
        let night = Hours::new(22 * 60, 6 * 60).unwrap();
        assert!(night.contains(23 * 60));
        assert!(night.contains(0));
        assert!(night.contains(6 * 60 - 1));
        assert!(!night.contains(6 * 60));
        assert!(!night.contains(12 * 60));
        let day = Hours::new(8 * 60, 23 * 60).unwrap();
        assert!(day.contains(8 * 60));
        assert!(!day.contains(23 * 60));
        assert!(Hours::new(0, 0).unwrap().contains(777));
        assert!(Hours::new(1440, 0).is_none());

        let mut c = ceiling();
        c.hours = Some(day);
        let mut a = ask(Asked::New(KeyKind::ApiKey));
        a.minute_of_day = 7 * 60;
        assert_eq!(
            check(&c, &a),
            Verdict::Refused(Refusal::OutsideHours { hours: day })
        );
        assert_eq!(
            Refusal::OutsideHours { hours: day }.to_string(),
            "this identity may only ask between 08:00 and 23:00"
        );
    }

    #[test]
    fn approver_may_lower_but_not_raise() {
        let c = ceiling();
        let requested = Terms {
            duration_secs: 3600,
            uses: 3,
        };
        let mut a = ask(Asked::Existing(Some(facts(key(1)))));
        a.terms = Terms {
            duration_secs: 600,
            uses: 1,
        };
        assert_eq!(check_approval(&c, requested, &a), Ok(()));
        a.terms = Terms {
            duration_secs: 3601,
            uses: 1,
        };
        assert_eq!(
            check_approval(&c, requested, &a),
            Err(ApprovalError::AboveRequest)
        );
    }

    #[test]
    fn closed_ceiling_allows_nothing() {
        let c = Ceiling::closed();
        assert!(!check(&c, &ask(Asked::New(KeyKind::ApiKey))).is_allowed());
        assert!(!check(&c, &ask(Asked::Existing(Some(facts(key(1)))))).is_allowed());
    }

    #[test]
    fn serde_round_trip() {
        let c = ceiling();
        let j = serde_json::to_string(&c).unwrap();
        assert_eq!(serde_json::from_str::<Ceiling>(&j).unwrap(), c);
    }
}
