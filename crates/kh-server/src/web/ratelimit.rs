//! A small in-memory sliding-window limiter, keyed by a bucket name and the client address.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
pub struct RateLimiter {
    hits: Mutex<HashMap<(&'static str, IpAddr), VecDeque<Instant>>>,
}

impl RateLimiter {
    /// Records a hit and says whether it is within `max` hits per `window`.
    pub fn allow(&self, bucket: &'static str, ip: IpAddr, max: usize, window: Duration) -> bool {
        let now = Instant::now();
        let Ok(mut map) = self.hits.lock() else {
            return false;
        };
        if map.len() > 10_000 {
            map.retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) < window));
        }
        let q = map.entry((bucket, ip)).or_default();
        while q.front().is_some_and(|t| now.duration_since(*t) >= window) {
            q.pop_front();
        }
        if q.len() >= max {
            return false;
        }
        q.push_back(now);
        true
    }

    /// Whether `bucket` already holds `max` hits in `window`, without recording one.
    pub fn exhausted(
        &self,
        bucket: &'static str,
        ip: IpAddr,
        max: usize,
        window: Duration,
    ) -> bool {
        let now = Instant::now();
        let Ok(map) = self.hits.lock() else {
            return true;
        };
        map.get(&(bucket, ip)).is_some_and(|q| {
            q.iter()
                .filter(|t| now.duration_since(**t) < window)
                .count()
                >= max
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits() {
        let r = RateLimiter::default();
        let ip: IpAddr = [10, 0, 0, 1].into();
        for _ in 0..3 {
            assert!(r.allow("t", ip, 3, Duration::from_secs(60)));
        }
        assert!(!r.allow("t", ip, 3, Duration::from_secs(60)));
        assert!(r.allow("other", ip, 3, Duration::from_secs(60)));
    }
}
