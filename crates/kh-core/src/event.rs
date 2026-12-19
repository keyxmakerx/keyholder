//! The hash-chained event log, without storage. Spec 4.6 and 6.1.
//!
//! Every event commits to the one before it. An event's hash is SHA-256 over
//! a fixed domain string and a length-prefixed encoding of its fields,
//! including the previous event's hash. The first event's previous hash is 32
//! zero bytes.
//!
//! The chain detects any edit, insertion, deletion or reordering inside the
//! log, because every later hash would change. It cannot by itself detect the
//! newest events being cut off, or the whole log being rewritten by someone
//! who can write the database. That is what anchors are for: the head hash is
//! sent outside the app (alert channels, the log stack), and [`Verifier`]
//! checks the log against those copies. A log shorter than an anchor fails.
//!
//! Event data must never hold a secret value, a token, a setup code or a raw
//! signed assertion. Store a hash of an assertion instead.

use crate::id::{IdError, IdentityId, PersonId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// Domain separation for event hashes. Changing the encoding means changing
/// this string, so old and new hashes can never be confused.
pub const HASH_DOMAIN: &[u8] = b"keyholder/event/v1";

/// The longest event kind, in bytes.
pub const MAX_KIND_LEN: usize = 64;

/// A SHA-256 hash in the chain.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EventHash(pub [u8; 32]);

impl EventHash {
    /// The previous hash of the first event.
    pub const GENESIS: Self = Self([0; 32]);

    /// Lower-case hex, 64 characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for b in self.0 {
            s.push(char::from(HEX[usize::from(b >> 4)]));
            s.push(char::from(HEX[usize::from(b & 0xf)]));
        }
        s
    }

    /// Parses exactly 64 lower-case hex characters.
    #[must_use]
    pub fn from_hex(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.len() != 64 {
            return None;
        }
        let nib = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = (nib(b[2 * i])? << 4) | nib(b[2 * i + 1])?;
        }
        Some(Self(out))
    }
}

impl fmt::Display for EventHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for EventHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EventHash({self})")
    }
}

impl Serialize for EventHash {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for EventHash {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        Self::from_hex(&s).ok_or_else(|| serde::de::Error::custom("not a 64-character hex hash"))
    }
}

/// A dotted, lower-case event kind such as `loan.created` or `auth.step_up`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EventKind(String);

impl EventKind {
    /// Checks the form: two or more segments of `a` to `z` and `_`, separated
    /// by dots, each segment starting with a letter, at most 64 bytes.
    #[must_use]
    pub fn new(s: &str) -> Option<Self> {
        if s.is_empty() || s.len() > MAX_KIND_LEN {
            return None;
        }
        let mut segments = 0;
        for seg in s.split('.') {
            let mut chars = seg.bytes();
            if !chars.next().is_some_and(|c| c.is_ascii_lowercase()) {
                return None;
            }
            if !chars.all(|c| c.is_ascii_lowercase() || c == b'_') {
                return None;
            }
            segments += 1;
        }
        (segments >= 2).then(|| Self(s.to_owned()))
    }

    /// The kind.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Who caused an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Actor {
    /// An owner or approver.
    Person(PersonId),
    /// An AI identity.
    Identity(IdentityId),
    /// Keyholder itself: expiry, the seal watcher, the drift check.
    System,
    /// The recovery CLI inside the container.
    Recovery,
}

impl Actor {
    /// Parses the stored form: `person:p_…`, `identity:i_…`, `system` or
    /// `recovery`.
    ///
    /// # Errors
    ///
    /// Returns an [`IdError`] if the form or the id is wrong.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        match s {
            "system" => Ok(Self::System),
            "recovery" => Ok(Self::Recovery),
            _ => {
                if let Some(id) = s.strip_prefix("person:") {
                    PersonId::parse(id).map(Self::Person)
                } else if let Some(id) = s.strip_prefix("identity:") {
                    IdentityId::parse(id).map(Self::Identity)
                } else {
                    Err(IdError::WrongPrefix)
                }
            }
        }
    }
}

impl fmt::Display for Actor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Person(p) => write!(f, "person:{p}"),
            Self::Identity(i) => write!(f, "identity:{i}"),
            Self::System => f.write_str("system"),
            Self::Recovery => f.write_str("recovery"),
        }
    }
}

/// The fields of one event exactly as stored, which is exactly what is hashed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainRecord {
    /// Position in the log, from 1, with no gaps.
    pub seq: i64,
    /// When it was written, in Unix milliseconds.
    pub at_ms: i64,
    /// The kind, for example `loan.created`.
    pub kind: String,
    /// The actor's stored form.
    pub actor: String,
    /// The id the event is about, if any.
    pub subject: Option<String>,
    /// The event's data as stored: a JSON object's text.
    pub data: String,
    /// The previous event's hash.
    pub prev_hash: EventHash,
}

impl ChainRecord {
    /// The hash of this record.
    #[must_use]
    pub fn hash(&self) -> EventHash {
        let mut h = Sha256::new();
        field(&mut h, HASH_DOMAIN);
        field(&mut h, &self.prev_hash.0);
        field(&mut h, &self.seq.to_be_bytes());
        field(&mut h, &self.at_ms.to_be_bytes());
        field(&mut h, self.kind.as_bytes());
        field(&mut h, self.actor.as_bytes());
        match &self.subject {
            None => h.update([0u8]),
            Some(s) => {
                h.update([1u8]);
                field(&mut h, s.as_bytes());
            }
        }
        field(&mut h, self.data.as_bytes());
        EventHash(h.finalize().into())
    }
}

/// Length-prefixed, so no two different records encode the same way.
fn field(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
}

/// A copy of the head kept outside the app: the hash of event `seq`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    /// The event's position.
    pub seq: i64,
    /// Its hash.
    pub hash: EventHash,
}

/// The end of a verified chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    /// How many events were checked; the last one's position.
    pub seq: i64,
    /// The last event's hash, or [`EventHash::GENESIS`] for an empty log.
    pub hash: EventHash,
}

/// How a chain failed to verify. The first failure is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainError {
    /// An event is missing, repeated or out of order.
    Sequence {
        /// The position that should come next.
        expected: i64,
        /// The position found.
        found: i64,
    },
    /// An event does not point at the one before it.
    BrokenLink {
        /// The event.
        seq: i64,
    },
    /// An event's stored hash is not the hash of its fields: it was edited.
    Tampered {
        /// The event.
        seq: i64,
    },
    /// An anchor names a hash the log does not have at that position.
    AnchorMismatch {
        /// The anchor's position.
        seq: i64,
    },
    /// An anchor is past the end of the log: newer events were removed.
    Truncated {
        /// The log's last position.
        head: i64,
        /// The anchor's position.
        anchor: i64,
    },
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Sequence { expected, found } => {
                write!(f, "expected event {expected} but found event {found}")
            }
            Self::BrokenLink { seq } => {
                write!(f, "event {seq} does not follow the event before it")
            }
            Self::Tampered { seq } => write!(f, "event {seq} was changed after it was written"),
            Self::AnchorMismatch { seq } => {
                write!(
                    f,
                    "event {seq} does not match the copy kept outside the app"
                )
            }
            Self::Truncated { head, anchor } => write!(
                f,
                "the log ends at event {head} but a copy kept outside the app has event {anchor}"
            ),
        }
    }
}

impl std::error::Error for ChainError {}

/// Walks a chain one event at a time, so a store can stream rows into it.
#[derive(Debug, Clone)]
pub struct Verifier {
    head: Head,
    /// Sorted by position, newest last; checked as the walk passes them.
    anchors: Vec<Anchor>,
    next_anchor: usize,
}

impl Verifier {
    /// A verifier that starts at the beginning of the log and checks the log
    /// against `anchors`.
    #[must_use]
    pub fn new(mut anchors: Vec<Anchor>) -> Self {
        anchors.sort_by_key(|a| a.seq);
        Self {
            head: Head {
                seq: 0,
                hash: EventHash::GENESIS,
            },
            anchors,
            next_anchor: 0,
        }
    }

    /// Checks the next event and its stored hash.
    ///
    /// # Errors
    ///
    /// Returns the first problem found.
    pub fn push(&mut self, record: &ChainRecord, stored_hash: EventHash) -> Result<(), ChainError> {
        let expected = self.head.seq + 1;
        if record.seq != expected {
            return Err(ChainError::Sequence {
                expected,
                found: record.seq,
            });
        }
        if record.prev_hash != self.head.hash {
            return Err(ChainError::BrokenLink { seq: record.seq });
        }
        let hash = record.hash();
        if hash != stored_hash {
            return Err(ChainError::Tampered { seq: record.seq });
        }
        while let Some(a) = self.anchors.get(self.next_anchor) {
            if a.seq > record.seq {
                break;
            }
            if a.seq < record.seq || a.hash != hash {
                // An anchor below the current position was skipped only if it
                // named a position the log never had, such as 0 or a negative.
                return Err(ChainError::AnchorMismatch { seq: a.seq });
            }
            self.next_anchor += 1;
        }
        self.head = Head {
            seq: record.seq,
            hash,
        };
        Ok(())
    }

    /// Ends the walk.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError::Truncated`] if an anchor is past the last event,
    /// or [`ChainError::AnchorMismatch`] for an anchor that never matched.
    pub fn finish(self) -> Result<Head, ChainError> {
        if let Some(a) = self.anchors.get(self.next_anchor) {
            if a.seq > self.head.seq {
                return Err(ChainError::Truncated {
                    head: self.head.seq,
                    anchor: a.seq,
                });
            }
            return Err(ChainError::AnchorMismatch { seq: a.seq });
        }
        Ok(self.head)
    }
}

/// Verifies a whole chain held in memory.
///
/// # Errors
///
/// Returns the first problem found.
pub fn verify<'a>(
    events: impl IntoIterator<Item = (&'a ChainRecord, EventHash)>,
    anchors: Vec<Anchor>,
) -> Result<Head, ChainError> {
    let mut v = Verifier::new(anchors);
    for (record, hash) in events {
        v.push(record, hash)?;
    }
    v.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(n: i64) -> Vec<(ChainRecord, EventHash)> {
        let mut prev = EventHash::GENESIS;
        (1..=n)
            .map(|seq| {
                let r = ChainRecord {
                    seq,
                    at_ms: 1_766_160_000_000 + seq,
                    kind: "loan.created".into(),
                    actor: "system".into(),
                    subject: (seq % 2 == 0).then(|| format!("s{seq}")),
                    data: format!("{{\"n\":{seq}}}"),
                    prev_hash: prev,
                };
                prev = r.hash();
                (r, prev)
            })
            .collect()
    }

    fn run(c: &[(ChainRecord, EventHash)], anchors: Vec<Anchor>) -> Result<Head, ChainError> {
        verify(c.iter().map(|(r, h)| (r, *h)), anchors)
    }

    #[test]
    fn known_vector() {
        // Pins the encoding; computed independently with Python hashlib, see
        // docs/event-chain.md. If this changes, HASH_DOMAIN must change too.
        let r = ChainRecord {
            seq: 1,
            at_ms: 0,
            kind: "setup.started".into(),
            actor: "system".into(),
            subject: None,
            data: "{}".into(),
            prev_hash: EventHash::GENESIS,
        };
        assert_eq!(
            r.hash().to_hex(),
            "f86dc367724ef722ef5842441f003dd962149b252dc223e4bb5e3379f8a04fb8"
        );
    }

    #[test]
    fn good_chain_verifies() {
        let c = chain(10);
        let head = run(&c, vec![]).unwrap();
        assert_eq!(head.seq, 10);
        assert_eq!(head.hash, c[9].1);
        assert_eq!(
            run(&[], vec![]).unwrap(),
            Head {
                seq: 0,
                hash: EventHash::GENESIS
            }
        );
        let anchors = vec![
            Anchor {
                seq: 10,
                hash: c[9].1,
            },
            Anchor {
                seq: 3,
                hash: c[2].1,
            },
        ];
        assert!(run(&c, anchors).is_ok());
    }

    #[test]
    fn detects_edits() {
        let mut c = chain(5);
        c[2].0.data = "{\"n\":99}".into();
        assert_eq!(run(&c, vec![]), Err(ChainError::Tampered { seq: 3 }));
    }

    #[test]
    fn detects_a_rehashed_edit() {
        // Someone edits event 3 and fixes its own hash; event 4 no longer links.
        let mut c = chain(5);
        c[2].0.data = "{\"n\":99}".into();
        c[2].1 = c[2].0.hash();
        assert_eq!(run(&c, vec![]), Err(ChainError::BrokenLink { seq: 4 }));
    }

    #[test]
    fn detects_deletion_and_reorder() {
        let mut c = chain(5);
        c.remove(2);
        assert_eq!(
            run(&c, vec![]),
            Err(ChainError::Sequence {
                expected: 3,
                found: 4
            })
        );
        let mut c = chain(5);
        c.swap(1, 2);
        assert_eq!(
            run(&c, vec![]),
            Err(ChainError::Sequence {
                expected: 2,
                found: 3
            })
        );
    }

    #[test]
    fn anchors_catch_truncation_and_rewrites() {
        let c = chain(5);
        let anchor = Anchor {
            seq: 5,
            hash: c[4].1,
        };
        assert_eq!(
            run(&c[..3], vec![anchor]),
            Err(ChainError::Truncated { head: 3, anchor: 5 })
        );
        // A whole rewritten log verifies on its own but not against the anchor.
        let mut forged = chain(5);
        forged[0].0.data = "{\"forged\":true}".into();
        let mut prev = EventHash::GENESIS;
        for (r, h) in &mut forged {
            r.prev_hash = prev;
            *h = r.hash();
            prev = *h;
        }
        assert!(run(&forged, vec![]).is_ok());
        assert_eq!(
            run(&forged, vec![anchor]),
            Err(ChainError::AnchorMismatch { seq: 5 })
        );
        assert_eq!(
            run(
                &c,
                vec![Anchor {
                    seq: 0,
                    hash: EventHash::GENESIS
                }]
            ),
            Err(ChainError::AnchorMismatch { seq: 0 })
        );
    }

    #[test]
    fn subject_none_differs_from_empty() {
        let mut a = chain(1).remove(0).0;
        a.subject = None;
        let mut b = a.clone();
        b.subject = Some(String::new());
        assert_ne!(a.hash(), b.hash());
    }

    #[test]
    fn hex_round_trip() {
        let h = chain(1)[0].1;
        assert_eq!(EventHash::from_hex(&h.to_hex()), Some(h));
        assert_eq!(EventHash::from_hex(&h.to_hex().to_uppercase()), None);
        assert_eq!(EventHash::from_hex("00"), None);
    }

    #[test]
    fn kinds() {
        for ok in ["loan.created", "auth.step_up", "a.b.c"] {
            assert!(EventKind::new(ok).is_some(), "{ok}");
        }
        for bad in [
            "loan",
            "Loan.created",
            "loan..created",
            ".loan",
            "loan.",
            "loan.1x",
            "loan.cre ated",
            "",
        ] {
            assert!(EventKind::new(bad).is_none(), "{bad}");
        }
        assert!(EventKind::new(&format!("a.{}", "b".repeat(63))).is_none());
    }

    #[test]
    fn actors() {
        let p = PersonId::from_parts(1, [2; 10]).unwrap();
        for a in [Actor::Person(p), Actor::System, Actor::Recovery] {
            assert_eq!(Actor::parse(&a.to_string()), Ok(a));
        }
        assert!(Actor::parse("person:i_00000000000000000000000000").is_err());
        assert!(Actor::parse("root").is_err());
    }
}
