//! Which machine a request came from.
//!
//! That is the socket's address, unless the socket is a reverse proxy named in
//! `KEYHOLDER_TRUSTED_PROXIES`: then it is the last address in `X-Forwarded-For` that is not
//! itself a trusted proxy. The header is ignored from anyone else, because anyone can write it.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::HeaderMap;
use axum::http::request::Parts;
use kh_core::net::Net;
use kh_lend::Caller;

use super::AppState;

const FORWARDED_FOR: &str = "x-forwarded-for";
/// Headers a proxy adds. One of these from a peer that is not trusted means a proxy is in front
/// that Keyholder was not told about.
const PROXY_HEADERS: [&str; 3] = [FORWARDED_FOR, "forwarded", "x-real-ip"];

/// Works out the caller from the socket's address and the headers.
#[must_use]
pub fn caller(peer: IpAddr, headers: &HeaderMap, trusted: &[Net]) -> Caller {
    let is_trusted = |ip: IpAddr| trusted.iter().any(|n| n.contains(ip));
    let peer = peer.to_canonical();
    if !is_trusted(peer) {
        return Caller {
            ip: peer,
            known: !PROXY_HEADERS.iter().any(|h| headers.contains_key(*h)),
        };
    }
    let unknown = Caller {
        ip: peer,
        known: false,
    };
    // Each proxy appends the address it saw, so read from the right and stop at the first address
    // that no trusted proxy vouches for. What is further left was written by the client.
    let lines: Vec<&[u8]> = headers
        .get_all(FORWARDED_FOR)
        .iter()
        .map(axum::http::HeaderValue::as_bytes)
        .collect();
    for line in lines.iter().rev() {
        let Ok(line) = std::str::from_utf8(line) else {
            return unknown;
        };
        for hop in line.rsplit(',') {
            let hop = hop.trim();
            let ip = hop
                .parse::<IpAddr>()
                .or_else(|_| hop.parse::<SocketAddr>().map(|s| s.ip()));
            match ip {
                Ok(ip) if is_trusted(ip.to_canonical()) => {}
                Ok(ip) => {
                    return Caller {
                        ip: ip.to_canonical(),
                        known: true,
                    };
                }
                Err(_) => return unknown,
            }
        }
    }
    unknown
}

/// The caller of a request.
#[derive(Clone, Copy, Debug)]
pub struct From(pub Caller);

/// The caller's address alone, for rate limits.
#[derive(Clone, Copy, Debug)]
pub struct ClientIp(pub IpAddr);

impl FromRequestParts<AppState> for From {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        app: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip());
        Ok(Self(match peer {
            Some(p) => caller(p, &parts.headers, &app.cfg.trusted_proxies),
            None => Caller {
                ip: IpAddr::from([0, 0, 0, 0]),
                known: false,
            },
        }))
    }
}

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        app: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let From(c) = From::from_request_parts(parts, app).await?;
        Ok(Self(c.ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(peer: &str, xff: &[&str]) -> (String, bool) {
        let trusted = [
            Net::parse("10.0.0.1").unwrap(),
            Net::parse("172.16.0.0/12").unwrap(),
        ];
        let mut h = HeaderMap::new();
        for v in xff {
            h.append(FORWARDED_FOR, v.parse().unwrap());
        }
        let c = caller(peer.parse().unwrap(), &h, &trusted);
        (c.ip.to_string(), c.known)
    }

    fn known(ip: &str) -> (String, bool) {
        (ip.into(), true)
    }

    fn unknown(ip: &str) -> (String, bool) {
        (ip.into(), false)
    }

    #[test]
    fn direct_callers_are_the_socket() {
        assert_eq!(at("192.168.1.5", &[]), known("192.168.1.5"));
        assert_eq!(at("::ffff:192.168.1.5", &[]), known("192.168.1.5"));
    }

    #[test]
    fn forwarding_headers_count_only_from_a_trusted_proxy() {
        // Anyone can write the header, so it never changes the address.
        assert_eq!(at("192.168.1.5", &["192.168.1.9"]), unknown("192.168.1.5"));
        assert_eq!(at("10.0.0.1", &["192.168.1.9"]), known("192.168.1.9"));
        assert_eq!(at("10.0.0.1", &["192.168.1.9:4711"]), known("192.168.1.9"));
    }

    #[test]
    fn the_client_cannot_choose_its_address_through_the_proxy() {
        // The client sent "192.168.1.9"; the proxy appended the address it saw.
        assert_eq!(
            at("10.0.0.1", &["192.168.1.9, 192.168.1.66"]),
            known("192.168.1.66")
        );
        assert_eq!(
            at("10.0.0.1", &["192.168.1.9", "192.168.1.66"]),
            known("192.168.1.66")
        );
        // Two trusted proxies in a row.
        assert_eq!(
            at("10.0.0.1", &["192.168.1.9, 192.168.1.66, 172.18.0.2"]),
            known("192.168.1.66")
        );
    }

    #[test]
    fn a_proxy_that_says_nothing_useful_leaves_the_machine_unknown() {
        assert_eq!(at("10.0.0.1", &[]), unknown("10.0.0.1"));
        assert_eq!(at("10.0.0.1", &["unknown"]), unknown("10.0.0.1"));
        assert_eq!(at("10.0.0.1", &["172.18.0.2"]), unknown("10.0.0.1"));
        assert_eq!(at("10.0.0.1", &["192.168.1.9, "]), unknown("10.0.0.1"));
    }
}
