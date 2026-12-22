//! A small in-memory sliding-window limiter, keyed by a bucket name and who is calling.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Entries kept before old ones are cleared out.
const PRUNE_AT: usize = 10_000;

/// Who a hit counts for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Who(Key);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Address(IpAddr),
    Token(IpAddr, [u8; 32]),
}

impl Who {
    /// One token from one address. Only the token's SHA-256 is kept.
    #[must_use]
    pub fn token(ip: IpAddr, token: &str) -> Self {
        Self(Key::Token(
            network(ip),
            crate::util::sha256(token.as_bytes()),
        ))
    }
}

impl From<IpAddr> for Who {
    fn from(ip: IpAddr) -> Self {
        Self(Key::Address(network(ip)))
    }
}

/// An IPv6 machine can pick any address in its /64, so the whole /64 counts as one.
fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX)).into(),
        v4 @ IpAddr::V4(_) => v4,
    }
}

#[derive(Debug)]
struct Entry {
    hits: VecDeque<Instant>,
    /// This entry's own window: buckets have different ones, and clearing out must respect each.
    window: Duration,
}

impl Entry {
    fn drop_old(&mut self, now: Instant) {
        while self
            .hits
            .front()
            .is_some_and(|t| now.duration_since(*t) >= self.window)
        {
            self.hits.pop_front();
        }
    }
}

#[derive(Debug, Default)]
struct Entries {
    map: HashMap<(&'static str, Who), Entry>,
    /// The size at which old entries are next cleared out.
    prune_at: usize,
}

#[derive(Debug, Default)]
pub struct RateLimiter {
    hits: Mutex<Entries>,
}

impl RateLimiter {
    /// Records a hit and says whether it is within `max` hits per `window`. A hit over the limit isn't recorded.
    pub fn allow(
        &self,
        bucket: &'static str,
        who: impl Into<Who>,
        max: usize,
        window: Duration,
    ) -> bool {
        self.allow_at(Instant::now(), bucket, who.into(), max, window)
    }

    fn allow_at(
        &self,
        now: Instant,
        bucket: &'static str,
        who: Who,
        max: usize,
        window: Duration,
    ) -> bool {
        let Ok(mut all) = self.hits.lock() else {
            return false;
        };
        if all.map.len() >= all.prune_at.max(PRUNE_AT) {
            all.map.retain(|_, e| {
                e.drop_old(now);
                !e.hits.is_empty()
            });
            // Not again until it has doubled, so that a full map isn't walked on every call.
            all.prune_at = all.map.len() * 2;
        }
        let e = all.map.entry((bucket, who)).or_insert_with(|| Entry {
            hits: VecDeque::new(),
            window,
        });
        e.window = window;
        e.drop_old(now);
        if e.hits.len() >= max {
            return false;
        }
        e.hits.push_back(now);
        true
    }

    /// Whether `bucket` already holds `max` hits in `window`, without recording one.
    pub fn exhausted(
        &self,
        bucket: &'static str,
        who: impl Into<Who>,
        max: usize,
        window: Duration,
    ) -> bool {
        let now = Instant::now();
        let Ok(all) = self.hits.lock() else {
            return true;
        };
        all.map.get(&(bucket, who.into())).is_some_and(|e| {
            e.hits
                .iter()
                .filter(|t| now.duration_since(**t) < window)
                .count()
                >= max
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn limits() {
        let r = RateLimiter::default();
        let ip: IpAddr = [10, 0, 0, 1].into();
        for _ in 0..3 {
            assert!(r.allow("t", ip, 3, MINUTE));
        }
        assert!(!r.allow("t", ip, 3, MINUTE));
        assert!(r.exhausted("t", ip, 3, MINUTE));
        assert!(r.allow("other", ip, 3, MINUTE));
        // Each token from an address has its own count.
        assert!(r.allow("t", Who::token(ip, "a"), 1, MINUTE));
        assert!(!r.allow("t", Who::token(ip, "a"), 1, MINUTE));
        assert!(r.allow("t", Who::token(ip, "b"), 1, MINUTE));
    }

    #[test]
    fn an_ipv6_network_counts_as_one_machine() {
        let who = |s: &str| Who::from(s.parse::<IpAddr>().unwrap());
        assert_eq!(who("2001:db8::1"), who("2001:db8::ffff:1"));
        assert_ne!(who("2001:db8::1"), who("2001:db8:0:1::1"));
        assert_eq!(who("::ffff:10.0.0.1"), who("10.0.0.1"));
    }

    #[test]
    fn clearing_out_keeps_what_still_counts() {
        let r = RateLimiter::default();
        let start = Instant::now();
        let ip = |n: u32| Who::from(IpAddr::from(n.to_be_bytes()));
        let slow = ip(1);
        assert!(r.allow_at(start, "slow", slow, 1, MINUTE * 10));
        for n in 0..2 * PRUNE_AT as u32 {
            r.allow_at(start, "quick", ip(n), 1, MINUTE);
        }
        // Two minutes later the quick ones are old, and a call with a short window clears them out.
        let later = start + MINUTE * 2;
        for n in 0..2 * PRUNE_AT as u32 {
            r.allow_at(later, "later", ip(n), 1, MINUTE);
        }
        assert!(r.hits.lock().unwrap().map.len() <= 2 * PRUNE_AT + 1);
        assert!(!r.allow_at(later, "slow", slow, 1, MINUTE * 10));
    }
}
