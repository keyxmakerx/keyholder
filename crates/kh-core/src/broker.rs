//! What a brokered key may be used for: the hosts it may be sent to, how it is
//! attached, and which requests are allowed. See decision 0002.
//!
//! Everything here is a pure check. Matching works on a [`Target`], a request
//! whose path has been made canonical, and the canonical form is also what the
//! broker sends. A path that two servers could read differently is refused, so
//! a rule cannot be passed by spelling a path another way.

use crate::model::{KeyKind, string_enum};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The most hosts one key may be sent to.
pub const MAX_HOSTS: usize = 8;
/// The most rules in each of the allow and deny lists.
pub const MAX_RULES: usize = 64;
/// The longest path or path pattern, in bytes.
pub const MAX_PATH: usize = 2048;
/// The longest query, in bytes.
pub const MAX_QUERY: usize = 4096;
/// The most query parameters one rule may name.
pub const MAX_PARAMS: usize = 32;
/// The longest name of a query parameter in a rule, in bytes.
pub const MAX_PARAM: usize = 64;
/// The longest certificate authority file, in bytes.
pub const MAX_CA: usize = 16 * 1024;

/// Why a destination is not valid. The message is for the owner who wrote it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid(&'static str);

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Invalid {}

/// Whether the broker must never connect to this address: the machine itself,
/// link-local addresses (where cloud metadata services live), and addresses
/// that are not one host. Private addresses are allowed.
///
/// The broker checks every address a name resolves to with this.
#[must_use]
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => is_forbidden_v6(v6),
    }
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    ip.octets()[0] == 0
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.octets()[0] >= 240
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Forms that carry an IPv4 address: mapped, compatible (which also covers
    // :: and ::1), NAT64 and 6to4.
    let embedded = |hi: u16, lo: u16| {
        let [a, b] = hi.to_be_bytes();
        let [c, d] = lo.to_be_bytes();
        is_forbidden_v4(Ipv4Addr::new(a, b, c, d))
    };
    if s[..5] == [0; 5] && (s[5] == 0 || s[5] == 0xffff) {
        return embedded(s[6], s[7]);
    }
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return embedded(s[6], s[7]);
    }
    if s[0] == 0x2002 {
        return embedded(s[1], s[2]);
    }
    ip.is_multicast()
        || ip.is_unicast_link_local()
        // The EC2 metadata service.
        || s == [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254]
}

/// A host a key may be sent to, always over `https`: a lower-case DNS name or
/// an IPv4 address, with a port when it is not 443.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Host {
    name: String,
    port: u16,
}

impl Host {
    /// Parses `name` or `name:port`.
    ///
    /// # Errors
    ///
    /// Anything but one exact host the broker may connect to.
    pub fn parse(s: &str) -> Result<Self, Invalid> {
        let (name, port) = match s.split_once(':') {
            None => (s, 443),
            Some((name, port)) => {
                let canonical = !port.starts_with('0') && port.bytes().all(|b| b.is_ascii_digit());
                match port.parse::<u16>() {
                    Ok(p) if canonical => (name, p),
                    _ => return Err(Invalid("the port is not a number from 1 to 65535")),
                }
            }
        };
        if name.is_empty() || name.len() > 253 {
            return Err(Invalid("a host name is 1 to 253 characters"));
        }
        let label_ok = |l: &str| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        };
        if !name.split('.').all(label_ok) {
            return Err(Invalid(
                "a host is one exact lower-case name, such as forge.example, with no wildcard, scheme or path",
            ));
        }
        // A last label that is a number is an address to most resolvers, in
        // forms such as 127.1 and 0x7f.1. Only the plain dotted form is allowed.
        let last = name.rsplit('.').next().unwrap_or(name);
        let numeric = last.bytes().all(|b| b.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
        if numeric {
            match name.parse::<Ipv4Addr>() {
                Ok(ip) if !is_forbidden_v4(ip) => {}
                Ok(_) => return Err(Invalid("the broker may not connect to that address")),
                Err(_) => return Err(Invalid("an address is written as four numbers")),
            }
        }
        if last == "localhost" {
            return Err(Invalid("the broker may not connect to that address"));
        }
        Ok(Self {
            name: name.to_owned(),
            port,
        })
    }

    /// The name or address, without the port.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.port == 443 {
            f.write_str(&self.name)
        } else {
            write!(f, "{}:{}", self.name, self.port)
        }
    }
}

impl TryFrom<String> for Host {
    type Error = Invalid;
    fn try_from(s: String) -> Result<Self, Invalid> {
        Self::parse(&s)
    }
}

impl From<Host> for String {
    fn from(h: Host) -> Self {
        h.to_string()
    }
}

/// How the credential is added to a request. Never in the URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "as", rename_all = "snake_case", deny_unknown_fields)]
pub enum Attach {
    /// `Authorization: Bearer <value>`.
    Bearer,
    /// `Authorization: Basic`, with the value as the password.
    Basic {
        /// The username. `None` for a login key, which holds its own.
        #[serde(default)]
        username: Option<String>,
    },
    /// A named header holding `prefix` and then the value.
    Header {
        /// The header's name, in lower case.
        name: String,
        /// Text before the value, such as `token `.
        #[serde(default)]
        prefix: String,
    },
}

/// Headers that carry the request itself or are handled hop by hop. A
/// credential never goes in one.
const RESERVED_HEADERS: &[&str] = &[
    "accept",
    "accept-encoding",
    "connection",
    "content-encoding",
    "content-length",
    "content-type",
    "cookie",
    "expect",
    "forwarded",
    "host",
    "keep-alive",
    "keyholder-broker",
    "origin",
    "range",
    "referer",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "user-agent",
    "via",
];

impl fmt::Display for Attach {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bearer => f.write_str("a bearer token"),
            Self::Basic { username: Some(u) } => write!(f, "the password of basic auth for {u}"),
            Self::Basic { username: None } => {
                f.write_str("basic auth, with the username the key holds")
            }
            Self::Header { name, prefix } if prefix.is_empty() => write!(f, "the header {name}"),
            Self::Header { name, prefix } => write!(f, "the header {name}, after {prefix:?}"),
        }
    }
}

impl Attach {
    fn check(&self) -> Result<(), Invalid> {
        match self {
            Self::Bearer | Self::Basic { username: None } => Ok(()),
            Self::Basic { username: Some(u) } => {
                let ok = (1..=200).contains(&u.len())
                    && u.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b':');
                ok.then_some(()).ok_or(Invalid(
                    "a username is 1 to 200 plain characters with no colon",
                ))
            }
            Self::Header { name, prefix } => {
                let name_ok = (1..=64).contains(&name.len())
                    && name
                        .bytes()
                        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
                    && !RESERVED_HEADERS.contains(&name.as_str())
                    && !name.starts_with("proxy-")
                    && !name.starts_with("x-forwarded-");
                if !name_ok {
                    return Err(Invalid(
                        "the credential's header is a lower-case name that is not part of the request itself",
                    ));
                }
                let prefix_ok =
                    prefix.len() <= 32 && prefix.bytes().all(|b| (0x20..0x7f).contains(&b));
                prefix_ok.then_some(()).ok_or(Invalid(
                    "the text before the value is at most 32 plain characters",
                ))
            }
        }
    }

    /// Whether a key of `kind` can be attached this way.
    ///
    /// # Errors
    ///
    /// A kind that is not a web credential, or a username in the wrong place.
    pub fn check_kind(&self, kind: KeyKind) -> Result<(), Invalid> {
        match (kind, self) {
            (KeyKind::Login, Self::Basic { username: None }) => Ok(()),
            (KeyKind::Login, _) => Err(Invalid(
                "a login is attached as basic auth, with the username it holds",
            )),
            (KeyKind::Password | KeyKind::ApiKey | KeyKind::Token, Self::Basic { username }) => {
                username
                    .is_some()
                    .then_some(())
                    .ok_or(Invalid("basic auth needs a username"))
            }
            (KeyKind::Password | KeyKind::ApiKey | KeyKind::Token, _) => Ok(()),
            (KeyKind::SshKey | KeyKind::Certificate | KeyKind::Env | KeyKind::Text, _) => Err(
                Invalid("this kind of key cannot be used through the broker"),
            ),
        }
    }
}

string_enum!(
    /// What a request does. Git over HTTPS has actions of its own, so a rule
    /// for `POST` never allows a push.
    Action {
        /// `GET`.
        Get => "GET",
        /// `HEAD`.
        Head => "HEAD",
        /// `POST`, other than git's.
        Post => "POST",
        /// `PUT`.
        Put => "PUT",
        /// `PATCH`.
        Patch => "PATCH",
        /// `DELETE`.
        Delete => "DELETE",
        /// Clone, fetch or pull over HTTPS.
        GitFetch => "git-fetch",
        /// Push over HTTPS.
        GitPush => "git-push",
    }
);

impl Action {
    /// Whether the path a rule matches is the repository's, not the request's.
    #[must_use]
    pub const fn is_git(self) -> bool {
        matches!(self, Self::GitFetch | Self::GitPush)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Part {
    Literal(String),
    /// `*`: any one segment.
    One,
    /// `**`, only at the end: any number of segments, or none.
    Rest,
}

/// A path pattern: `/repos/*/issues`, or `/api/**`. `*` stands for one whole
/// segment and `**`, at the end, for the rest of the path or nothing.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PathPattern(Vec<Part>);

/// How strictly a pattern's words are compared.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Compare {
    Allow,
    /// Reads the request generously: any letter case, and any extension, since
    /// some services serve `/user/tokens` as `/User/Tokens` or `tokens.json`.
    Deny,
}

impl PathPattern {
    /// Parses a pattern.
    ///
    /// # Errors
    ///
    /// Anything a request's canonical path could not match as written.
    pub fn parse(s: &str) -> Result<Self, Invalid> {
        if s.len() > MAX_PATH {
            return Err(Invalid("a path is at most 2048 characters"));
        }
        let Some(rest) = s.strip_prefix('/') else {
            return Err(Invalid("a path starts with /"));
        };
        if rest.is_empty() {
            return Ok(Self(Vec::new()));
        }
        let count = rest.split('/').count();
        let mut parts = Vec::with_capacity(count);
        for (i, seg) in rest.split('/').enumerate() {
            parts.push(match seg {
                "*" => Part::One,
                "**" if i + 1 == count => Part::Rest,
                _ if seg.contains('*') => {
                    return Err(Invalid(
                        "* stands for one whole part of a path, and ** only for the end of one",
                    ));
                }
                _ => match decode_segment(seg) {
                    Ok(d) => Part::Literal(d),
                    Err(_) => {
                        return Err(Invalid(
                            "a path has no empty or dot parts, encoded slashes, ; or needless encoding",
                        ));
                    }
                },
            });
        }
        Ok(Self(parts))
    }

    fn matches(&self, segments: &[String], git: bool, how: Compare) -> bool {
        let mut segs = segments.iter();
        for part in &self.0 {
            match part {
                Part::Rest => return true,
                Part::One => {
                    if segs.next().is_none() {
                        return false;
                    }
                }
                Part::Literal(want) => {
                    let Some(got) = segs.next() else { return false };
                    let (want, got) = if git {
                        (without_dot_git(want), without_dot_git(got))
                    } else {
                        (want.as_str(), got.as_str())
                    };
                    let same = match how {
                        Compare::Allow => want == got,
                        Compare::Deny => {
                            got.eq_ignore_ascii_case(want)
                                || got
                                    .split_at_checked(want.len())
                                    .is_some_and(|(head, tail)| {
                                        head.eq_ignore_ascii_case(want) && tail.starts_with('.')
                                    })
                        }
                    };
                    if !same {
                        return false;
                    }
                }
            }
        }
        segs.next().is_none()
    }
}

/// Forges serve the same repository with and without `.git`.
fn without_dot_git(s: &str) -> &str {
    match s.strip_suffix(".git") {
        Some(name) if !name.is_empty() => name,
        _ => s,
    }
}

impl fmt::Display for PathPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return f.write_str("/");
        }
        for p in &self.0 {
            f.write_str("/")?;
            match p {
                Part::Literal(l) => f.write_str(&encode_segment(l))?,
                Part::One => f.write_str("*")?,
                Part::Rest => f.write_str("**")?,
            }
        }
        Ok(())
    }
}

impl TryFrom<String> for PathPattern {
    type Error = Invalid;
    fn try_from(s: String) -> Result<Self, Invalid> {
        Self::parse(&s)
    }
}

impl From<PathPattern> for String {
    fn from(p: PathPattern) -> Self {
        p.to_string()
    }
}

/// The name of a query parameter a rule allows, decoded, in the letter case the
/// service uses.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Param(String);

impl Param {
    /// Parses a name.
    ///
    /// # Errors
    ///
    /// Anything that isn't one name as a service reads it: no `=` or value, no
    /// encoding, and nothing that separates parameters.
    pub fn parse(s: &str) -> Result<Self, Invalid> {
        let ok = |b: u8| {
            b.is_ascii_graphic()
                && !matches!(b, b'=' | b'&' | b';' | b'#' | b'?' | b'%' | b'+' | b'*')
        };
        if s.is_empty() || s.len() > MAX_PARAM || !s.bytes().all(ok) {
            return Err(Invalid(
                "after the ? come the names of parameters without values, such as ?page&per_page, or * for any",
            ));
        }
        if s.eq_ignore_ascii_case(METHOD_PARAM) {
            return Err(Invalid(
                "a request with _method is always refused, because it can replace the method",
            ));
        }
        Ok(Self(s.to_owned()))
    }
}

impl TryFrom<String> for Param {
    type Error = Invalid;
    fn try_from(s: String) -> Result<Self, Invalid> {
        Self::parse(&s)
    }
}

impl From<Param> for String {
    fn from(p: Param) -> Self {
        p.0
    }
}

/// Some actions on some paths. For a git action the path is the repository's,
/// such as `/owner/repo`.
///
/// It has no `Display`, because no query means something else in each list:
/// [`Access::may`] and [`Access::may_not`] write them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// The actions.
    pub actions: BTreeSet<Action>,
    /// The paths.
    pub path: PathPattern,
    /// The query parameters that may follow the path. An empty set refuses any
    /// query. `None` takes any query: it is what a rule from before rules covered
    /// queries means, and is left out of the JSON so that its hash stays the same.
    /// A deny rule always has `None`, since a query must not get around it.
    ///
    /// The queries git itself sends always belong to a git action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<BTreeSet<Param>>,
}

impl Rule {
    /// Parses a rule of what a key may do, as [`Access::may`] writes it: its actions, its path, and
    /// the query it takes, such as `GET HEAD /api/**`, `GET /search ?q&page` or `GET /api/** ?*`
    /// for any. Without a `?` part it refuses every query. Actions may be in any letter case.
    ///
    /// # Errors
    ///
    /// No action, one that does not exist, a path that is not a pattern, or a query part that is
    /// not a list of names.
    pub fn parse_may(s: &str) -> Result<Self, Invalid> {
        let (rest, query) = match s.split_once('?') {
            None => (s, Some(BTreeSet::new())),
            Some((rest, q)) if q.trim() == "*" => (rest, None),
            Some((rest, q)) => {
                let names = q.trim().split('&').map(Param::parse);
                (rest, Some(names.collect::<Result<BTreeSet<_>, _>>()?))
            }
        };
        let rule = Self {
            query,
            ..Self::parse_may_not(rest)?
        };
        rule.check_query()?;
        Ok(rule)
    }

    fn check_query(&self) -> Result<(), Invalid> {
        let named = self.query.as_ref().map_or(0, BTreeSet::len);
        if named > MAX_PARAMS {
            return Err(Invalid("a rule names at most 32 query parameters"));
        }
        if named > 0 && self.actions.iter().all(|a| a.is_git()) {
            return Err(Invalid(
                "a rule for git takes no query parameters: git's own are always allowed",
            ));
        }
        Ok(())
    }

    /// Parses a rule of what a key may not do, as [`Access::may_not`] writes it: its actions, then
    /// its path. It covers every query.
    ///
    /// # Errors
    ///
    /// No action, one that does not exist, a path that is not a pattern, or a query.
    pub fn parse_may_not(s: &str) -> Result<Self, Invalid> {
        if s.contains('?') {
            return Err(Invalid(
                "a rule of what it may never do covers every query, so it has no ? part",
            ));
        }
        let mut words: Vec<&str> = s.split_whitespace().collect();
        let path = words
            .pop()
            .filter(|w| w.starts_with('/'))
            .ok_or(Invalid("a rule ends with a path that starts with /"))?;
        let actions = words
            .iter()
            .map(|w| {
                Action::parse(&w.to_ascii_uppercase())
                    .or_else(|| Action::parse(&w.to_ascii_lowercase()))
                    .ok_or(Invalid(
                        "an action is GET, HEAD, POST, PUT, PATCH, DELETE, git-fetch or git-push",
                    ))
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        if actions.is_empty() {
            return Err(Invalid("a rule needs at least one action"));
        }
        Ok(Self {
            actions,
            path: PathPattern::parse(path)?,
            query: None,
        })
    }

    /// Whether the query is one this rule takes.
    fn takes_query(&self, t: &Target) -> bool {
        match &self.query {
            None => true,
            Some(names) => t
                .own_params()
                .all(|p| !t.action.is_git() && names.iter().any(|n| n.0 == *p)),
        }
    }

    /// The actions and the path.
    fn words(&self) -> String {
        let actions = self.actions.iter().map(|a| format!("{} ", a.as_str()));
        format!("{}{}", actions.collect::<String>(), self.path)
    }

    /// The rule as one of what a key may do.
    #[must_use]
    pub fn may(&self) -> String {
        let names = match &self.query {
            None => "*".to_owned(),
            Some(n) if n.is_empty() => return self.words(),
            Some(n) => n.iter().map(|p| p.0.as_str()).collect::<Vec<_>>().join("&"),
        };
        format!("{} ?{names}", self.words())
    }

    fn matches(&self, t: &Target, how: Compare) -> bool {
        self.actions.contains(&t.action)
            && self.path.matches(t.rule_segments(), t.action.is_git(), how)
    }
}

/// What a key may be used for. A request must match an allow rule and no deny
/// rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    /// What is allowed.
    pub allow: Vec<Rule>,
    /// What is refused even so.
    #[serde(default)]
    pub deny: Vec<Rule>,
}

impl Access {
    /// The rules of what is allowed, in words. [`Rule::parse_may`] reads them.
    #[must_use]
    pub fn may(&self) -> Vec<String> {
        self.allow.iter().map(Rule::may).collect()
    }

    /// The rules of what is refused even so, in words. [`Rule::parse_may_not`] reads them.
    #[must_use]
    pub fn may_not(&self) -> Vec<String> {
        self.deny.iter().map(Rule::words).collect()
    }

    /// `GET` and `HEAD` on every path, with no query: what a new brokered key starts with.
    #[must_use]
    pub fn read_only() -> Self {
        Self {
            allow: vec![Rule {
                actions: BTreeSet::from([Action::Get, Action::Head]),
                path: PathPattern(vec![Part::Rest]),
                query: Some(BTreeSet::new()),
            }],
            deny: Vec::new(),
        }
    }
}

/// Where a brokered key may be sent, how, and for what.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawDestination")]
pub struct Destination {
    hosts: Vec<Host>,
    attach: Attach,
    access: Access,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_pem: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDestination {
    hosts: Vec<Host>,
    attach: Attach,
    access: Access,
    #[serde(default)]
    ca_pem: Option<String>,
}

impl TryFrom<RawDestination> for Destination {
    type Error = Invalid;
    fn try_from(r: RawDestination) -> Result<Self, Invalid> {
        Self::new(r.hosts, r.attach, r.access, r.ca_pem)
    }
}

impl Destination {
    /// A destination. `ca_pem` is the service's own certificate authority; the
    /// system roots are used without one.
    ///
    /// # Errors
    ///
    /// Too many or repeated hosts, no or too many rules, or a part that is not
    /// valid.
    pub fn new(
        hosts: Vec<Host>,
        attach: Attach,
        access: Access,
        ca_pem: Option<String>,
    ) -> Result<Self, Invalid> {
        if hosts.is_empty() || hosts.len() > MAX_HOSTS {
            return Err(Invalid("a brokered key needs 1 to 8 hosts"));
        }
        if hosts.iter().collect::<BTreeSet<_>>().len() != hosts.len() {
            return Err(Invalid("a host is listed twice"));
        }
        attach.check()?;
        if access.allow.is_empty() {
            return Err(Invalid(
                "a brokered key needs something it is allowed to do",
            ));
        }
        if access.allow.len() > MAX_RULES || access.deny.len() > MAX_RULES {
            return Err(Invalid("a brokered key has at most 64 rules of each sort"));
        }
        if access
            .allow
            .iter()
            .chain(&access.deny)
            .any(|r| r.actions.is_empty())
        {
            return Err(Invalid("a rule needs at least one action"));
        }
        for r in &access.allow {
            r.check_query()?;
        }
        if access.deny.iter().any(|r| r.query.is_some()) {
            return Err(Invalid("a rule of what it may never do covers every query"));
        }
        if let Some(ca) = &ca_pem {
            // The broker parses it; this catches the wrong file, above all a private key.
            if ca.len() > MAX_CA
                || !ca.contains("-----BEGIN CERTIFICATE-----")
                || ca.contains("PRIVATE KEY")
            {
                return Err(Invalid(
                    "the certificate authority is a PEM certificate of at most 16 KiB, with no private key",
                ));
            }
        }
        Ok(Self {
            hosts,
            attach,
            access,
            ca_pem,
        })
    }

    /// The hosts.
    #[must_use]
    pub fn hosts(&self) -> &[Host] {
        &self.hosts
    }

    /// How the credential is attached.
    #[must_use]
    pub fn attach(&self) -> &Attach {
        &self.attach
    }

    /// What is allowed.
    #[must_use]
    pub fn access(&self) -> &Access {
        &self.access
    }

    /// The service's own certificate authority, if it has one.
    #[must_use]
    pub fn ca_pem(&self) -> Option<&str> {
        self.ca_pem.as_deref()
    }

    /// The destination in words, one line for each part: what a person reads before they approve,
    /// and what their passkey signs beside its hash.
    #[must_use]
    pub fn describe(&self) -> Vec<(&'static str, String)> {
        let rules = |lines: Vec<String>| {
            if lines.is_empty() {
                "nothing".to_owned()
            } else {
                lines.join("; ")
            }
        };
        let hosts: Vec<String> = self.hosts.iter().map(ToString::to_string).collect();
        vec![
            ("sent_to", hosts.join(", ")),
            ("sent_as", self.attach.to_string()),
            ("may", rules(self.access.may())),
            ("may_not", rules(self.access.may_not())),
            (
                "certificates",
                if self.ca_pem.is_some() {
                    "its own authority"
                } else {
                    "the system's"
                }
                .to_owned(),
            ),
        ]
    }

    /// Checks one request.
    ///
    /// # Errors
    ///
    /// The rule it broke.
    pub fn check(&self, host: &Host, target: &Target) -> Result<(), Denied> {
        self.decide(host, target).0
    }

    /// Checks one request, and gives the owner's rule that decided it, in words. There is none
    /// when the host is wrong or no rule matches. For [`Denied::Query`] it is the first rule that
    /// allows the same request without that query.
    pub fn decide(&self, host: &Host, target: &Target) -> (Result<(), Denied>, Option<String>) {
        if !self.hosts.contains(host) {
            return (Err(Denied::Host), None);
        }
        let Access { allow, deny } = &self.access;
        if let Some(r) = deny.iter().find(|r| r.matches(target, Compare::Deny)) {
            return (Err(Denied::DenyRule), Some(r.words()));
        }
        let mut allowing = allow.iter().filter(|r| r.matches(target, Compare::Allow));
        let Some(first) = allowing.clone().next() else {
            return (Err(Denied::NotAllowed), None);
        };
        match allowing.find(|r| r.takes_query(target)) {
            Some(r) => (Ok(()), Some(r.may())),
            None => (Err(Denied::Query), Some(first.may())),
        }
    }
}

/// Why the broker refuses a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    /// The key may not be sent to that host.
    Host,
    /// A deny rule matches.
    DenyRule,
    /// No allow rule matches.
    NotAllowed,
    /// An allow rule matches, but takes no query, or not all of this one.
    Query,
    /// The method is not one the broker forwards.
    Method,
    /// The path or query can be read in more than one way, or is too long.
    Ambiguous,
    /// A git request that is malformed, or Git LFS.
    Git,
}

impl Denied {
    /// A stable name for events and the API.
    #[must_use]
    pub const fn rule(self) -> &'static str {
        match self {
            Self::Host => "host_not_allowed",
            Self::DenyRule => "denied_by_rule",
            Self::NotAllowed => "not_allowed",
            Self::Query => "query_not_allowed",
            Self::Method => "method_not_supported",
            Self::Ambiguous => "ambiguous_path",
            Self::Git => "git_not_supported",
        }
    }
}

impl fmt::Display for Denied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Host => "this key may not be sent to that host",
            Self::DenyRule => "the owner's rules for this key refuse that request",
            Self::NotAllowed => "the owner's rules for this key do not allow that request",
            Self::Query => {
                "the owner's rules for this key allow that address, but not that query (the part \
                 after the ?)"
            }
            Self::Method => "the broker does not forward that method",
            Self::Ambiguous => {
                "the path or query is too long, or could be read in more than one way: no dot or \
                 empty parts, encoded slashes, ; or needless encoding"
            }
            Self::Git => "that git request is malformed, or is Git LFS, which is not supported",
        })
    }
}

impl std::error::Error for Denied {}

/// A request in canonical form: its action, and the exact path and query to
/// send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    action: Action,
    /// Decoded.
    segments: Vec<String>,
    trailing_slash: bool,
    query: Option<String>,
    /// The decoded names of the query's parameters.
    params: Vec<String>,
    /// How many leading segments name the repository, for a git action.
    repo_len: usize,
}

impl Target {
    /// Makes a request canonical. `path` starts with `/` and holds no query;
    /// both are as they came on the wire.
    ///
    /// # Errors
    ///
    /// [`Denied::Method`], [`Denied::Ambiguous`] or [`Denied::Git`].
    pub fn new(method: &str, path: &str, query: Option<&str>) -> Result<Self, Denied> {
        // Exact and upper case: HTTP methods are case-sensitive, and git's
        // actions are not methods.
        let method = Action::parse(method)
            .filter(|a| !a.is_git())
            .ok_or(Denied::Method)?;
        if path.len() > MAX_PATH || query.is_some_and(|q| q.len() > MAX_QUERY) {
            return Err(Denied::Ambiguous);
        }
        let mut rest = path.strip_prefix('/').ok_or(Denied::Ambiguous)?;
        let trailing_slash = rest.ends_with('/');
        rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.is_empty() && trailing_slash {
            return Err(Denied::Ambiguous);
        }
        let segments = if rest.is_empty() {
            Vec::new()
        } else {
            rest.split('/')
                .map(decode_segment)
                .collect::<Result<Vec<_>, _>>()?
        };
        let params = query.map(parse_query).transpose()?.unwrap_or_default();
        // Some frameworks let this replace the method.
        if params
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(METHOD_PARAM))
        {
            return Err(Denied::Ambiguous);
        }
        let (action, repo_len) = classify(method, &segments, &params)?;
        let target = Self {
            action,
            segments,
            trailing_slash,
            query: query.map(str::to_owned),
            params: params.into_iter().map(|(name, _)| name).collect(),
            repo_len,
        };
        // A bare `*` is sent encoded, so what is sent can be longer than what came.
        if target.path().len() > MAX_PATH {
            return Err(Denied::Ambiguous);
        }
        Ok(target)
    }

    /// What the request does.
    #[must_use]
    pub fn action(&self) -> Action {
        self.action
    }

    /// The path to send.
    #[must_use]
    pub fn path(&self) -> String {
        let mut s = String::new();
        for seg in &self.segments {
            s.push('/');
            s.push_str(&encode_segment(seg));
        }
        if self.segments.is_empty() || self.trailing_slash {
            s.push('/');
        }
        s
    }

    /// The query to send.
    #[must_use]
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    /// The names of the query's parameters, without the one git's own protocol sends.
    fn own_params(&self) -> impl Iterator<Item = &String> {
        // `classify` made sure that this git request has one `service`, and which it is.
        let refs = self.action.is_git() && self.segments.len() == self.repo_len + 2;
        self.params
            .iter()
            .filter(move |p| !(refs && p.eq_ignore_ascii_case("service")))
    }

    /// The part of the path a rule is matched against.
    fn rule_segments(&self) -> &[String] {
        self.segments.get(..self.repo_len).unwrap_or(&self.segments)
    }
}

/// Some frameworks let this parameter replace the method.
const METHOD_PARAM: &str = "_method";
const UPLOAD_PACK: &str = "git-upload-pack";
const RECEIVE_PACK: &str = "git-receive-pack";

/// Tells git's smart HTTP requests apart from the rest. Returns the action and
/// how many segments a rule is matched against.
fn classify(
    method: Action,
    segments: &[String],
    params: &[(String, String)],
) -> Result<(Action, usize), Denied> {
    let is = |s: &String, want: &str| s.eq_ignore_ascii_case(want);
    // LFS answers carry credentials for other hosts.
    if segments
        .windows(2)
        .any(|w| is(&w[0], "info") && is(&w[1], "lfs"))
    {
        return Err(Denied::Git);
    }
    let git = |action, tail: usize| match segments.len().checked_sub(tail) {
        Some(repo) if repo > 0 => Ok((action, repo)),
        _ => Err(Denied::Git),
    };
    if let [.., last] = segments {
        let service = if is(last, UPLOAD_PACK) {
            Some(Action::GitFetch)
        } else if is(last, RECEIVE_PACK) {
            Some(Action::GitPush)
        } else {
            None
        };
        if let Some(action) = service {
            return if method == Action::Post {
                git(action, 1)
            } else {
                Err(Denied::Git)
            };
        }
    }
    if let [.., info, refs] = segments
        && is(info, "info")
        && is(refs, "refs")
    {
        let mut services = params
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("service"));
        let service = services.next().map(|(_, v)| v.as_str());
        if services.next().is_some() {
            return Err(Denied::Git);
        }
        return match (method, service) {
            // Without a service this is a plain file read.
            (Action::Get | Action::Head, None) => Ok((method, segments.len())),
            (Action::Get, Some(UPLOAD_PACK)) => git(Action::GitFetch, 2),
            (Action::Get, Some(RECEIVE_PACK)) => git(Action::GitPush, 2),
            _ => Err(Denied::Git),
        };
    }
    Ok((method, segments.len()))
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Characters allowed bare in a segment. `;` is left out: some servers drop
/// what follows it before they route.
fn is_plain(b: u8) -> bool {
    is_unreserved(b)
        || matches!(
            b,
            b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b'=' | b':' | b'@'
        )
}

fn hex_digit(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// Decodes one path segment, refusing any that has more than one reading.
fn decode_segment(seg: &str) -> Result<String, Denied> {
    let mut out = Vec::with_capacity(seg.len());
    let mut bytes = seg.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let (hi, lo) = (
                bytes.next().and_then(hex_digit),
                bytes.next().and_then(hex_digit),
            );
            let (Some(hi), Some(lo)) = (hi, lo) else {
                return Err(Denied::Ambiguous);
            };
            let d = hi << 4 | lo;
            // An encoded letter is a second spelling of the same path; an
            // encoded %, slash or ; may be decoded again further on.
            if is_unreserved(d) || matches!(d, b'%' | b'/' | b'\\' | b';') || d.is_ascii_control() {
                return Err(Denied::Ambiguous);
            }
            out.push(d);
        } else if is_plain(b) {
            out.push(b);
        } else {
            return Err(Denied::Ambiguous);
        }
    }
    let s = String::from_utf8(out).map_err(|_| Denied::Ambiguous)?;
    if s.is_empty() || s == "." || s == ".." || s.chars().any(char::is_control) {
        return Err(Denied::Ambiguous);
    }
    Ok(s)
}

fn encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        // `*` is encoded so that a pattern holding a literal one reads back.
        if is_plain(b) && b != b'*' {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Splits a query into decoded names and values. The query is sent as it came,
/// so this only has to find the parameters the checks look for.
fn parse_query(q: &str) -> Result<Vec<(String, String)>, Denied> {
    let decode = |s: &str| -> Result<String, Denied> {
        let mut out = Vec::with_capacity(s.len());
        let mut bytes = s.bytes();
        while let Some(b) = bytes.next() {
            match b {
                b'%' => {
                    let (hi, lo) = (
                        bytes.next().and_then(hex_digit),
                        bytes.next().and_then(hex_digit),
                    );
                    let (Some(hi), Some(lo)) = (hi, lo) else {
                        return Err(Denied::Ambiguous);
                    };
                    out.push(hi << 4 | lo);
                }
                b'+' => out.push(b' '),
                _ => out.push(b),
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    };
    if q.bytes().any(|b| !b.is_ascii_graphic() || b == b'#') {
        return Err(Denied::Ambiguous);
    }
    // Some servers also split on `;`.
    q.split(['&', ';'])
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            Ok((decode(k)?, decode(v)?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(actions: &[Action], path: &str) -> Rule {
        Rule {
            actions: actions.iter().copied().collect(),
            path: PathPattern::parse(path).unwrap(),
            query: None,
        }
    }

    fn dest(allow: Vec<Rule>, deny: Vec<Rule>) -> Destination {
        Destination::new(
            vec![Host::parse("forge.example").unwrap()],
            Attach::Bearer,
            Access { allow, deny },
            None,
        )
        .unwrap()
    }

    fn ask(d: &Destination, method: &str, url: &str) -> Result<(), Denied> {
        let (path, query) = match url.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (url, None),
        };
        d.check(
            &Host::parse("forge.example").unwrap(),
            &Target::new(method, path, query)?,
        )
    }

    #[test]
    fn the_path_that_is_sent_keeps_to_the_limit_too() {
        let fits = format!("/{}", "*".repeat((MAX_PATH - 1) / 3));
        let t = Target::new("GET", &fits, None).unwrap();
        assert_eq!(Target::new("GET", &t.path(), None), Ok(t));
        let grows = format!("/{}", "*".repeat(MAX_PATH / 3 + 1));
        assert!(grows.len() < MAX_PATH);
        assert_eq!(Target::new("GET", &grows, None), Err(Denied::Ambiguous));
    }

    #[test]
    fn rules_read_as_they_are_written() {
        for (line, out) in [
            ("GET HEAD /**", "GET HEAD /**"),
            ("  get\thead   /api/* ", "GET HEAD /api/*"),
            ("Git-Push /owner/repo", "git-push /owner/repo"),
            ("git-push /owner/repo ?*", "git-push /owner/repo ?*"),
            ("GET /**?*", "GET /** ?*"),
            ("GET /** ? * ", "GET /** ?*"),
            ("GET /search?q&page", "GET /search ?page&q"),
            (
                "GET /a ?filter[name]&$top&a.b",
                "GET /a ?$top&a.b&filter[name]",
            ),
        ] {
            let r = Rule::parse_may(line).unwrap();
            assert_eq!(r.may(), out);
            assert_eq!(Rule::parse_may(&r.may()).unwrap(), r);
        }
        let deny = Rule::parse_may_not("get /admin/**").unwrap();
        assert_eq!((deny.words().as_str(), deny.query), ("GET /admin/**", None));
        for bad in [
            "",
            "/api",
            "GET",
            "GET api",
            "FETCH /api",
            "GET /a /b",
            "GET /a/../b",
            "GET /a ?",
            "GET /a ?x&",
            "GET /a ?x=1",
            "GET /a ?x y",
            "GET /a ?x ?y",
            "GET /a ?x*",
            "GET /a ?*&x",
            "GET /a ?x;y",
            "GET /a ?%78",
            "GET /a ?_Method",
            "? GET /a",
            "git-fetch /a ?x",
        ] {
            assert!(Rule::parse_may(bad).is_err(), "{bad:?}");
        }
        assert!(Rule::parse_may_not("GET /a ?*").is_err());
        let many = |n: usize| {
            let names: Vec<String> = (0..n).map(|i| format!("p{i}")).collect();
            Rule::parse_may(&format!("GET /a ?{}", names.join("&")))
        };
        assert!(many(MAX_PARAMS).is_ok());
        assert!(many(MAX_PARAMS + 1).is_err());
    }

    /// Destinations as the page writes them.
    fn written(allow: &[&str], deny: &[&str]) -> Destination {
        dest(
            allow.iter().map(|r| Rule::parse_may(r).unwrap()).collect(),
            deny.iter()
                .map(|r| Rule::parse_may_not(r).unwrap())
                .collect(),
        )
    }

    #[test]
    fn a_rule_takes_only_the_query_it_names() {
        let d = written(
            &["GET /**", "GET /search ?q&page", "POST /any ?*"],
            &["GET /admin/**"],
        );
        for (m, u) in [
            ("GET", "/x"),
            ("GET", "/search"),
            ("GET", "/search?q=a%26b&page=2"),
            ("GET", "/search?page"),
            ("GET", "/search?page=1&page=2"),
            ("GET", "/search?%70age=1"),
            ("POST", "/any?whatever=1"),
            ("POST", "/any?"),
        ] {
            assert_eq!(ask(&d, m, u), Ok(()), "{u}");
        }
        for u in [
            "/x?page=1",
            "/x?",
            "/search?",
            "/search?q=a&admin=1",
            "/search?q=a;admin=1",
            "/search?q=a&",
            "/search?Q=a",
            "/search?q%00=a",
            "/search?q%FF=a",
            "/search?%2571=a",
            "/search?q[]=a",
            "/search?+q=a",
            "/any?whatever=1",
        ] {
            assert_eq!(ask(&d, "GET", u), Err(Denied::Query), "{u}");
        }
        // A query never gets around a refusal, and never hides that nothing allows the path.
        assert_eq!(ask(&d, "GET", "/admin/x?q=1"), Err(Denied::DenyRule));
        assert_eq!(ask(&d, "POST", "/x?q=1"), Err(Denied::NotAllowed));

        let host = Host::parse("forge.example").unwrap();
        let why = |u: &str, q: &str| d.decide(&host, &Target::new("GET", u, Some(q)).unwrap()).1;
        assert_eq!(why("/search", "q=1").unwrap(), "GET /search ?page&q");
        assert_eq!(why("/search", "x=1").unwrap(), "GET /**");
        assert_eq!(why("/admin", "x=1").unwrap(), "GET /admin/**");
    }

    #[test]
    fn git_brings_its_own_query() {
        let d = written(&["git-fetch git-push /me/app"], &[]);
        let old = written(&["git-fetch git-push /me/app ?*"], &[]);
        for (m, u) in [
            ("GET", "/me/app/info/refs?service=git-upload-pack"),
            ("GET", "/me/app.git/info/refs?service=git-receive-pack"),
            ("POST", "/me/app/git-upload-pack"),
        ] {
            assert_eq!(ask(&d, m, u), Ok(()), "{u}");
            assert_eq!(ask(&old, m, u), Ok(()), "{u}");
        }
        for (m, u) in [
            ("GET", "/me/app/info/refs?service=git-upload-pack&x=1"),
            ("POST", "/me/app/git-upload-pack?x=1"),
            ("POST", "/me/app/git-receive-pack?service=git-receive-pack"),
        ] {
            assert_eq!(ask(&d, m, u), Err(Denied::Query), "{u}");
            assert_eq!(ask(&old, m, u), Ok(()), "{u}");
        }
        // Names are for the other actions of the same rule.
        let both = written(&["GET git-fetch /me/app ?x"], &[]);
        assert_eq!(ask(&both, "GET", "/me/app?x=1"), Ok(()));
        assert_eq!(
            ask(&both, "POST", "/me/app/git-upload-pack?x=1"),
            Err(Denied::Query)
        );
    }

    #[test]
    fn a_rule_from_before_queries_takes_any_and_keeps_its_hash() {
        let old = r#"{"hosts":["forge.example"],"attach":{"as":"bearer"},"access":{"allow":[{"actions":["GET"],"path":"/**"}],"deny":[]}}"#;
        let d: Destination = serde_json::from_str(old).unwrap();
        assert_eq!(ask(&d, "GET", "/x?anything=1"), Ok(()));
        assert_eq!(d.access().may(), ["GET /** ?*"]);
        assert_eq!(serde_json::to_string(&d).unwrap(), old);

        let new = written(&["GET /**", "GET /search ?q"], &[]);
        let json = serde_json::to_string(&new).unwrap();
        assert!(json.contains(r#"{"actions":["GET"],"path":"/**","query":[]}"#));
        assert!(json.contains(r#"{"actions":["GET"],"path":"/search","query":["q"]}"#));
        assert_eq!(serde_json::from_str::<Destination>(&json).unwrap(), new);
        for (from, to) in [
            (r#"["q"]"#, r#"["q=1"]"#),
            (r#"["q"]"#, r#"[""]"#),
            (
                r#""deny":[]"#,
                r#""deny":[{"actions":["GET"],"path":"/a","query":[]}]"#,
            ),
        ] {
            let changed = json.replacen(from, to, 1);
            assert_ne!(changed, json);
            assert!(
                serde_json::from_str::<Destination>(&changed).is_err(),
                "{changed}"
            );
        }
    }

    #[test]
    fn hosts() {
        for ok in [
            "forge.example",
            "forge.example:3000",
            "forge",
            "10.0.0.5",
            "192.168.1.4:8443",
            "xn--bcher-kva.example",
        ] {
            assert_eq!(Host::parse(ok).unwrap().to_string(), ok);
        }
        assert_eq!(
            Host::parse("forge.example:443").unwrap(),
            Host::parse("forge.example").unwrap()
        );
        for bad in [
            "",
            "*.example",
            "Forge.example",
            "forge.example.",
            "forge..example",
            "-forge.example",
            "https://forge.example",
            "forge.example/x",
            "user@forge.example",
            "forge.example:",
            "forge.example:0",
            "forge.example:0443",
            "forge.example:+443",
            "forge.example:70000",
            "localhost",
            "a.localhost",
            "127.0.0.1",
            "127.1",
            "2130706433",
            "0x7f.1",
            "0x7f000001",
            "010.0.0.1",
            "0.0.0.0",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "[::1]",
            "::1",
        ] {
            assert!(Host::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn addresses_a_name_may_not_resolve_to() {
        for bad in [
            "127.0.0.1",
            "0.1.2.3",
            "169.254.169.254",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "fe80::1",
            "ff02::1",
            "fd00:ec2::254",
        ] {
            assert!(is_forbidden_ip(bad.parse().unwrap()), "{bad}");
        }
        for ok in [
            "10.0.0.5",
            "100.64.0.1",
            "192.168.1.4",
            "203.0.113.9",
            "::ffff:10.0.0.5",
            "fd12:3456::1",
            "2001:db8::1",
        ] {
            assert!(!is_forbidden_ip(ok.parse().unwrap()), "{ok}");
        }
    }

    #[test]
    fn a_new_key_only_reads() {
        let d = Destination::new(
            vec![Host::parse("forge.example").unwrap()],
            Attach::Bearer,
            Access::read_only(),
            None,
        )
        .unwrap();
        for url in ["/", "/api/v1/user", "/api/v1/repos/"] {
            assert_eq!(ask(&d, "GET", url), Ok(()), "{url}");
            assert_eq!(ask(&d, "HEAD", url), Ok(()), "{url}");
        }
        assert_eq!(ask(&d, "GET", "/api/v1/user?page=2"), Err(Denied::Query));
        for m in ["POST", "PUT", "PATCH", "DELETE"] {
            assert_eq!(ask(&d, m, "/api/v1/user"), Err(Denied::NotAllowed), "{m}");
        }
        for m in [
            "get",
            "CONNECT",
            "TRACE",
            "OPTIONS",
            "git-push",
            "git-fetch",
            "",
        ] {
            assert_eq!(ask(&d, m, "/api/v1/user"), Err(Denied::Method), "{m}");
        }
        // Reading an API does not include cloning.
        assert_eq!(
            ask(&d, "GET", "/me/app.git/info/refs?service=git-upload-pack"),
            Err(Denied::NotAllowed)
        );
    }

    #[test]
    fn only_the_listed_hosts() {
        let d = dest(vec![rule(&[Action::Get], "/**")], vec![]);
        let t = Target::new("GET", "/", None).unwrap();
        for other in ["evil.example", "forge.example:8443", "a.forge.example"] {
            assert_eq!(d.check(&Host::parse(other).unwrap(), &t), Err(Denied::Host));
        }
    }

    #[test]
    fn patterns() {
        let get = |p: &str| dest(vec![rule(&[Action::Get], p)], vec![]);
        let cases: &[(&str, &[&str], &[&str])] = &[
            ("/", &["/"], &["/a"]),
            ("/a", &["/a", "/a/"], &["/", "/a/b", "/A", "/a.json"]),
            ("/a/*", &["/a/b", "/a/b.c"], &["/a", "/a/b/c"]),
            ("/a/*/c", &["/a/b/c"], &["/a/c", "/a/b/d"]),
            ("/a/**", &["/a", "/a/b", "/a/b/c"], &["/", "/ab"]),
            ("/a%20b", &["/a%20b"], &["/a+b"]),
        ];
        for (p, yes, no) in cases {
            for u in *yes {
                assert_eq!(ask(&get(p), "GET", u), Ok(()), "{p} {u}");
            }
            for u in *no {
                assert_eq!(ask(&get(p), "GET", u), Err(Denied::NotAllowed), "{p} {u}");
            }
            assert_eq!(PathPattern::parse(p).unwrap().to_string(), *p);
        }
        for bad in [
            "", "a", "/a*", "/**/a", "//", "/a//b", "/a/", "/a/../b", "/%2e%2e", "/a%2Fb", "/a;b",
            "/%61", "/a?b", "/a b",
        ] {
            assert!(PathPattern::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn deny_wins_however_the_path_is_spelt() {
        let d = dest(
            vec![rule(&[Action::Get, Action::Post], "/**")],
            vec![rule(&[Action::Get, Action::Post], "/user/tokens/**")],
        );
        assert_eq!(ask(&d, "POST", "/user/keys"), Ok(()));
        for u in [
            "/user/tokens",
            "/user/tokens/",
            "/user/tokens/7",
            "/User/TOKENS",
            "/user/tokens.json",
            "/user/tokens?x=1",
        ] {
            assert_eq!(ask(&d, "POST", u), Err(Denied::DenyRule), "{u}");
        }
        for u in [
            "/user//tokens",
            "//user/tokens",
            "/user/./tokens",
            "/user/x/../tokens",
            "/user/x/%2e%2e/tokens",
            "/user/x/.%2E/tokens",
            "/user/%74okens",
            "/user%2Ftokens",
            "/user%2ftokens",
            "/user%252Ftokens",
            "/user%5Ctokens",
            "/user\\tokens",
            "/user;x=1/tokens",
            "/user%3Bx/tokens",
            "/user/tokens%00",
            "/user/tokens%0a",
            "/user/tokens%C2%85",
            "/user/tokens%FF",
            "/user/tokens%",
            "/user/tokens%2",
            "/user/tokens%+1",
            "/user/tokens#x",
            "/user/tokens x",
            "/user/tokens//",
            "//",
            "user/tokens",
            "",
        ] {
            assert_eq!(ask(&d, "POST", u), Err(Denied::Ambiguous), "{u}");
        }
    }

    #[test]
    fn method_overrides_and_bad_queries_are_refused() {
        let d = dest(vec![rule(&[Action::Post], "/**")], vec![]);
        for q in [
            "_method=DELETE",
            "a=1&_METHOD=put",
            "a;%5Fmethod=x",
            "a=%zz",
        ] {
            assert_eq!(
                ask(&d, "POST", &format!("/x?{q}")),
                Err(Denied::Ambiguous),
                "{q}"
            );
        }
        assert_eq!(ask(&d, "POST", "/x?method=delete"), Ok(()));
    }

    #[test]
    fn sends_what_it_matched() {
        for (path, sent) in [
            ("/", "/"),
            ("/a/b/", "/a/b/"),
            ("/a%20b/%c3%a9", "/a%20b/%C3%A9"),
            ("/@scope/x:y", "/@scope/x:y"),
            ("/a%3Fb", "/a%3Fb"),
            ("/a%23b", "/a%23b"),
        ] {
            let t = Target::new("GET", path, Some("q=%41&b")).unwrap();
            assert_eq!(t.path(), sent);
            assert_eq!(t.query(), Some("q=%41&b"));
            // Canonical means doing it again changes nothing.
            assert_eq!(Target::new("GET", sent, Some("q=%41&b")).unwrap(), t);
        }
    }

    #[test]
    fn git_has_its_own_actions() {
        const FETCH: &[(&str, &str)] = &[
            ("GET", "/me/app.git/info/refs?service=git-upload-pack"),
            ("POST", "/me/app.git/git-upload-pack"),
            ("POST", "/me/app/git-upload-pack"),
        ];
        const PUSH: &[(&str, &str)] = &[
            ("GET", "/me/app.git/info/refs?service=git-receive-pack"),
            ("GET", "/me/app/info/refs?service=git%2Dreceive-pack"),
            ("POST", "/me/app.git/git-receive-pack"),
        ];
        let fetch = dest(vec![rule(&[Action::GitFetch], "/me/app")], vec![]);
        let push = dest(vec![rule(&[Action::GitPush], "/me/app.git")], vec![]);
        for (m, u) in FETCH {
            assert_eq!(ask(&fetch, m, u), Ok(()), "{u}");
            assert_eq!(ask(&push, m, u), Err(Denied::NotAllowed), "{u}");
        }
        for (m, u) in PUSH {
            assert_eq!(ask(&push, m, u), Ok(()), "{u}");
            assert_eq!(ask(&fetch, m, u), Err(Denied::NotAllowed), "{u}");
        }
        assert_eq!(
            ask(&push, "POST", "/me/other.git/git-receive-pack"),
            Err(Denied::NotAllowed)
        );
        // Every plain method on every path still never pushes or fetches.
        let all = dest(
            vec![rule(
                &[
                    Action::Get,
                    Action::Head,
                    Action::Post,
                    Action::Put,
                    Action::Patch,
                    Action::Delete,
                ],
                "/**",
            )],
            vec![],
        );
        for (m, u) in FETCH.iter().chain(PUSH) {
            assert_eq!(ask(&all, m, u), Err(Denied::NotAllowed), "{u}");
        }
        for (m, u) in [
            ("GET", "/me/app/git-receive-pack"),
            ("PUT", "/me/app/git-receive-pack"),
            ("HEAD", "/me/app/info/refs?service=git-receive-pack"),
            ("POST", "/me/app/info/refs?service=git-receive-pack"),
            ("GET", "/me/app/info/refs?service=GIT-RECEIVE-PACK"),
            ("GET", "/me/app/info/refs?service="),
            (
                "GET",
                "/me/app/info/refs?service=git-upload-pack&service=git-receive-pack",
            ),
            (
                "GET",
                "/me/app/info/refs?service=git-upload-pack;service=git-receive-pack",
            ),
            ("POST", "/git-receive-pack"),
            ("POST", "/me/app.git/info/lfs/objects/batch"),
        ] {
            assert_eq!(ask(&all, m, u), Err(Denied::Git), "{m} {u}");
        }
        assert_eq!(
            ask(&all, "POST", "/me/app/GIT-RECEIVE-PACK"),
            Err(Denied::NotAllowed)
        );
    }

    #[test]
    fn a_denied_repository_stays_denied() {
        let d = dest(
            vec![rule(&[Action::GitPush], "/me/*")],
            vec![rule(&[Action::GitPush], "/me/infra")],
        );
        assert_eq!(ask(&d, "POST", "/me/app.git/git-receive-pack"), Ok(()));
        for u in [
            "/me/infra/git-receive-pack",
            "/me/infra.git/git-receive-pack",
            "/me/Infra.git/git-receive-pack",
        ] {
            assert_eq!(ask(&d, "POST", u), Err(Denied::DenyRule), "{u}");
        }
    }

    #[test]
    fn attachments() {
        let header = |name: &str, prefix: &str| Attach::Header {
            name: name.into(),
            prefix: prefix.into(),
        };
        let basic = |u: Option<&str>| Attach::Basic {
            username: u.map(str::to_owned),
        };
        for ok in [
            Attach::Bearer,
            basic(None),
            basic(Some("bot")),
            header("private-token", ""),
            header("authorization", "token "),
        ] {
            assert!(ok.check().is_ok(), "{ok:?}");
        }
        for bad in [
            basic(Some("")),
            basic(Some("a:b")),
            basic(Some("a\nb")),
            header("", ""),
            header("X-Api-Key", ""),
            header("host", ""),
            header("cookie", ""),
            header("proxy-authorization", ""),
            header("x-api-key\r\nhost", ""),
            header("x-api-key", "a\r\nb"),
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
        assert!(basic(None).check_kind(KeyKind::Login).is_ok());
        assert!(basic(Some("bot")).check_kind(KeyKind::Login).is_err());
        assert!(Attach::Bearer.check_kind(KeyKind::Login).is_err());
        assert!(basic(None).check_kind(KeyKind::Token).is_err());
        assert!(basic(Some("bot")).check_kind(KeyKind::Password).is_ok());
        for k in [
            KeyKind::SshKey,
            KeyKind::Certificate,
            KeyKind::Env,
            KeyKind::Text,
        ] {
            assert!(Attach::Bearer.check_kind(k).is_err(), "{k}");
        }
    }

    #[test]
    fn json_is_checked_when_it_is_read() {
        let d = dest(
            vec![rule(&[Action::Get, Action::GitPush], "/me/*")],
            vec![rule(&[Action::Delete], "/**")],
        );
        let s = serde_json::to_string(&d).unwrap();
        assert_eq!(
            s,
            r#"{"hosts":["forge.example"],"attach":{"as":"bearer"},"access":{"allow":[{"actions":["GET","git-push"],"path":"/me/*"}],"deny":[{"actions":["DELETE"],"path":"/**"}]}}"#
        );
        assert_eq!(serde_json::from_str::<Destination>(&s).unwrap(), d);
        for (from, to) in [
            (r#"["forge.example"]"#, "[]"),
            (r#"["forge.example"]"#, r#"["127.0.0.1"]"#),
            (r#"["forge.example"]"#, r#"["a.example","a.example"]"#),
            (r#"["GET","git-push"]"#, "[]"),
            (r#"["GET","git-push"]"#, r#"["CONNECT"]"#),
            (r#""/me/*""#, r#""/me/../x""#),
            (r#"{"as":"bearer"}"#, r#"{"as":"header","name":"host"}"#),
            (r#"{"as":"bearer"}"#, r#"{"as":"query"}"#),
            (r#"{"hosts""#, r#"{"extra":1,"hosts""#),
            (r#"{"hosts""#, r#"{"ca_pem":"not a certificate","hosts""#),
        ] {
            let changed = s.replacen(from, to, 1);
            assert_ne!(changed, s, "{from}");
            assert!(
                serde_json::from_str::<Destination>(&changed).is_err(),
                "{changed}"
            );
        }
    }

    #[test]
    fn a_private_key_is_not_a_ca() {
        let ca = |s: &str| {
            Destination::new(
                vec![Host::parse("forge.example").unwrap()],
                Attach::Bearer,
                Access::read_only(),
                Some(s.to_owned()),
            )
        };
        let cert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        assert!(ca(cert).is_ok());
        assert!(ca(&format!("{cert}-----BEGIN PRIVATE KEY-----\n")).is_err());
        assert!(ca(&cert.repeat(400)).is_err());
    }
}
