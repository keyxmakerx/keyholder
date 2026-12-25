//! Network addresses as Keyholder compares them: the machine an agent's token is bound to, and
//! the reverse proxies whose forwarding headers may be believed.
//!
//! An IPv4 address mapped into IPv6 (`::ffff:10.0.0.5`) is the same machine as `10.0.0.5`, so
//! every address is put in its canonical form before it is stored or compared.

use std::fmt;
use std::net::IpAddr;

/// A range of addresses: `10.0.0.5`, `10.0.0.0/24` or `fd00:1:2:3::/64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Net {
    addr: IpAddr,
    prefix: u8,
}

fn bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(a) => (u128::from(u32::from(a)) << 96, 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    }
}

impl Net {
    /// Just this address.
    #[must_use]
    pub fn one(ip: IpAddr) -> Self {
        let addr = ip.to_canonical();
        Self {
            addr,
            prefix: bits(addr).1,
        }
    }

    /// Parses an address, or an address and a prefix length. `None` for anything else: a prefix
    /// of 0, one longer than the address, or bits set after the prefix, which is usually a typo.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let Some((a, p)) = s.split_once('/') else {
            return s.parse().ok().map(Self::one);
        };
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let addr: IpAddr = a.parse().ok()?;
        let prefix: u8 = p.parse().ok()?;
        let (v, len) = bits(addr);
        // A mapped IPv4 range has two readings, so it must be written as IPv4.
        if prefix == 0 || prefix > len || addr != addr.to_canonical() {
            return None;
        }
        (v & !mask(prefix) == 0).then_some(Self { addr, prefix })
    }

    /// Whether `ip` is in the range.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_ipv4() == self.addr.is_ipv4()
            && (bits(ip).0 ^ bits(self.addr).0) & mask(self.prefix) == 0
    }

    /// Whether every address in `other` is in this range too.
    #[must_use]
    pub fn covers(&self, other: &Self) -> bool {
        self.prefix <= other.prefix && self.contains(other.addr)
    }

    /// Whether this can stand for one machine: a single unicast address, or one IPv6 /64, which
    /// is what a machine with changing privacy addresses has.
    #[must_use]
    pub fn is_one_machine(&self) -> bool {
        let single = self.prefix == bits(self.addr).1;
        (single || (self.addr.is_ipv6() && self.prefix == 64))
            && !self.addr.is_unspecified()
            && !self.addr.is_multicast()
            && self.addr != IpAddr::from([255, 255, 255, 255])
    }
}

/// The top `prefix` bits. `prefix` is 1 to 128.
fn mask(prefix: u8) -> u128 {
    u128::MAX << (128 - u32::from(prefix))
}

impl fmt::Display for Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.prefix == bits(self.addr).1 {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_and_prints() {
        for s in ["10.0.0.5", "10.0.0.0/24", "fd00::5", "fd00:1:2:3::/64"] {
            assert_eq!(Net::parse(s).unwrap().to_string(), s);
        }
        assert_eq!(Net::parse("10.0.0.5/32").unwrap().to_string(), "10.0.0.5");
        assert_eq!(
            Net::parse("::ffff:10.0.0.5").unwrap().to_string(),
            "10.0.0.5"
        );
        for bad in [
            "",
            "/",
            "10.0.0.5/",
            "10.0.0.5/24",
            "10.0.0.0/33",
            "0.0.0.0/0",
            "::/0",
            "fd00::/129",
            "10.0.0.0/+8",
            "host",
            "10.0.0.5 ",
            "::ffff:10.0.0.0/120",
            "10.0.0.0/8/8",
        ] {
            assert!(Net::parse(bad).is_none(), "accepted {bad:?}");
        }
    }

    #[test]
    fn contains() {
        let n = Net::parse("10.0.0.0/24").unwrap();
        assert!(n.contains(ip("10.0.0.255")) && n.contains(ip("::ffff:10.0.0.1")));
        assert!(!n.contains(ip("10.0.1.0")) && !n.contains(ip("a00::")));
        let one = Net::one(ip("::ffff:10.0.0.5"));
        assert!(one.contains(ip("10.0.0.5")) && !one.contains(ip("10.0.0.4")));
        let v6 = Net::parse("fd00:1:2:3::/64").unwrap();
        assert!(v6.contains(ip("fd00:1:2:3:ffff::1")) && !v6.contains(ip("fd00:1:2:4::1")));
    }

    #[test]
    fn covers() {
        let net = |s| Net::parse(s).unwrap();
        let n = net("10.0.0.0/24");
        assert!(n.covers(&n) && n.covers(&net("10.0.0.7")) && n.covers(&net("10.0.0.128/25")));
        assert!(!n.covers(&net("10.0.0.0/23")) && !n.covers(&net("10.0.1.1")));
        assert!(!n.covers(&net("fd00::/64")));
    }

    #[test]
    fn one_machine() {
        for good in ["10.0.0.5", "127.0.0.1", "fd00::5", "fd00:1:2:3::/64"] {
            assert!(Net::parse(good).unwrap().is_one_machine(), "{good}");
        }
        for bad in [
            "10.0.0.0/24",
            "fd00::/48",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
        ] {
            assert!(!Net::parse(bad).unwrap().is_one_machine(), "{bad}");
        }
    }
}
