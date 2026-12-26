//! The stricter form of a recorded text, for a copy that leaves the owner's machines (decision 0008).
//!
//! It works the other way round from [`crate::redact`]: that removes what looks like a secret, and this keeps only what
//! is known to be none. What isn't on a list here becomes a marker with its length.

use super::words::{is_code, split};
use crate::redact::MARK;
use crate::root::command::base_name;
use crate::secretlike::{is_token, looks_secret};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// What a marker stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// A machine or another host.
    Host,
    /// An IP address.
    Address,
    /// An account.
    Account,
    /// A key that Keyholder holds.
    Key,
    /// An AI.
    Ai,
    /// A person who uses this Keyholder.
    Person,
}

impl Class {
    const fn word(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Address => "address",
            Self::Account => "account",
            Self::Key => "key",
            Self::Ai => "ai",
            Self::Person => "person",
        }
    }
}

#[derive(Debug)]
struct Known {
    /// In lower case, or as it is if only that counts.
    find: String,
    exact: bool,
    class: Class,
    name: String,
}

/// Makes the stricter form for one review. The same name gets the same marker all through it.
#[derive(Debug, Default)]
pub struct Strict {
    known: Vec<Known>,
    given: BTreeMap<(Class, String), usize>,
}

/// The longest part of a path that is kept.
const LONGEST_PART: usize = 40;
/// The longest word of a reason that is kept.
const LONGEST_WORD: usize = 20;
/// The shortest mix of letters and digits that counts as made by chance.
const SHORTEST_MIX: usize = 8;

impl Strict {
    /// Names something, so that a marker stands for it wherever it comes up. Upper and lower case count as the same.
    pub fn know(&mut self, class: Class, name: &str) {
        let name = name.trim();
        if name.is_empty() {
            return;
        }
        self.add(class, name, name.to_ascii_lowercase(), false);
        // A person is also called by a part of their name. Written small it may be an ordinary word.
        if class == Class::Person {
            for part in name.split_whitespace().filter(|p| *p != name) {
                self.add(class, name, part.to_owned(), true);
            }
        }
    }

    fn add(&mut self, class: Class, name: &str, find: String, exact: bool) {
        if self
            .known
            .iter()
            .any(|k| k.find == find && k.exact == exact)
        {
            return;
        }
        self.known.push(Known {
            find,
            exact,
            class,
            name: name.to_owned(),
        });
        // The longest first, so that a name inside another one doesn't hide it.
        self.known
            .sort_by(|a, b| b.find.len().cmp(&a.find.len()).then(a.find.cmp(&b.find)));
    }

    /// The marker of a name, such as `[host 2]`.
    pub fn mark(&mut self, class: Class, name: &str) -> String {
        let n = 1 + self.given.keys().filter(|(c, _)| *c == class).count();
        let n = *self
            .given
            .entry((class, name.to_ascii_lowercase()))
            .or_insert(n);
        format!("[{} {n}]", class.word())
    }

    /// Every marker that was given, with what it stands for.
    #[must_use]
    pub fn given(&self) -> Vec<(String, String)> {
        let mut out: Vec<_> = self
            .given
            .iter()
            .map(|((c, name), n)| (*c, *n, name.clone()))
            .collect();
        out.sort();
        out.into_iter()
            .map(|(c, n, name)| (format!("[{} {n}]", c.word()), name))
            .collect()
    }

    /// The first known name in a text, if it stands there as a word of its own: where it is, and its marker.
    fn find(&mut self, text: &str) -> Option<(std::ops::Range<usize>, String)> {
        let lower = text.to_ascii_lowercase();
        let alone = |at: usize, len: usize| {
            let joins = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
            !joins(text[..at].chars().next_back()) && !joins(text[at + len..].chars().next())
        };
        let (at, len, class, name) = self.known.iter().find_map(|k| {
            let hay = if k.exact { text } else { &lower };
            hay.match_indices(&k.find)
                .find(|(at, m)| alone(*at, m.len()))
                .map(|(at, m)| (at, m.len(), k.class, k.name.clone()))
        })?;
        Some((at..at + len, self.mark(class, &name)))
    }

    /// A program's file. In the folders that only root can write to, every ordinary name is kept.
    pub fn program(&mut self, path: &str) -> String {
        const SYSTEM: &[&str] = &["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"];
        if SYSTEM.iter().any(|s| path.starts_with(s))
            && !path.starts_with("/usr/local/")
            && path.split('/').skip(1).all(ordinary)
        {
            return path.to_owned();
        }
        self.path(path)
    }

    /// A path, with markers for its parts that are names, or that look long, random or secret.
    pub fn path(&mut self, path: &str) -> String {
        if is_blob(path) {
            return length(path);
        }
        // In a path from the current folder, `home` is more often a part of a program.
        let whole = path.starts_with(['/', '~']) || path.split('/').any(|p| p == "..");
        // `~` lies beside the homes of others.
        let mut before: Vec<&str> = path.strip_prefix('~').map(|_| "home").into_iter().collect();
        let mut out = Vec::new();
        for p in path.split('/') {
            let named = !matches!(p, "" | "." | ".." | "*") && !p.starts_with('~') && p != MARK;
            out.push(if named && whole && holds_accounts(&before) {
                self.account(p)
            } else {
                self.part(p)
            });
            match p {
                "" | "." => {}
                ".." => {
                    before.pop();
                }
                _ => before.push(p),
            }
        }
        out.join("/")
    }

    /// A part of a path that is named after an account.
    fn account(&mut self, p: &str) -> String {
        match self.find(p) {
            Some((at, marker)) if at == (0..p.len()) => marker,
            _ => self.mark(Class::Account, p),
        }
    }

    fn part(&mut self, p: &str) -> String {
        if matches!(p, "" | "." | ".." | "~") || p == MARK {
            return p.to_owned();
        }
        if let Some(account) = p.strip_prefix('~') {
            return format!("~{}", self.mark(Class::Account, account));
        }
        if let Some((at, marker)) = self.find(p) {
            let (before, after) = (p[..at.start].to_owned(), p[at.end..].to_owned());
            let (before, after) = (self.rest(&before), self.rest(&after));
            return format!("{before}{marker}{after}");
        }
        if p.parse::<IpAddr>().is_ok() {
            return self.mark(Class::Address, p);
        }
        let inside = address_in(p)
            .map(|(at, a)| (at, Class::Address, a))
            .or_else(|| host_in(p).map(|at| (at.clone(), Class::Host, p[at].to_owned())));
        if let Some((at, class, name)) = inside {
            let (before, after) = (self.rest(&p[..at.start]), self.rest(&p[at.end..]));
            return format!("{before}{}{after}", self.mark(class, &name));
        }
        if ordinary(p) { p.to_owned() } else { length(p) }
    }

    /// What is left of a part beside a name in it.
    fn rest(&mut self, p: &str) -> String {
        if p.is_empty() || p.chars().all(|c| "._-+".contains(c)) {
            p.to_owned()
        } else {
            self.part(p)
        }
    }

    /// The arguments of a program, from the line that was recorded. The program's own name is left out.
    pub fn args(&mut self, program: &str, line: &str) -> String {
        let known = subcommands(base_name(program));
        // Such as `gh pr create`, and never a word after the first that isn't known.
        let mut commands = 2;
        let mut out = Vec::new();
        let mut hide = false;
        for w in split(line).into_iter().skip(1) {
            let hidden = std::mem::replace(&mut hide, hides_next(base_name(program), &w));
            if w == MARK || w == "--" || w == "-" {
                // What comes after `--` is the value still.
                hide = hidden && w == "--";
                out.push(w);
            } else if hidden && !is_option(&w) {
                out.push(self.hidden(&w));
            } else if w.starts_with('-') {
                out.push(self.option(&w));
            } else if commands > 0 && known.contains(&w.as_str()) {
                commands -= 1;
                out.push(w);
            } else {
                if commands == 1 {
                    commands = 0;
                }
                out.push(self.value(&w));
            }
        }
        out.join(" ")
    }

    fn option(&mut self, w: &str) -> String {
        if is_option(w) {
            return w.to_owned();
        }
        match w.split_once('=') {
            Some((name, value)) if is_option(name) && is_credential(name) => {
                format!("{name}={}", self.hidden(value))
            }
            Some((name, value)) if is_option(name) => format!("{name}={}", self.value(value)),
            _ => length(w),
        }
    }

    /// What follows an option for a password, a key or a user. However it is written, it isn't shown.
    fn hidden(&mut self, w: &str) -> String {
        if w == MARK {
            return w.to_owned();
        }
        match self.find(w) {
            Some((at, marker)) if at == (0..w.len()) => marker,
            _ => length(w),
        }
    }

    fn value(&mut self, w: &str) -> String {
        if w == MARK {
            return w.to_owned();
        }
        if w.is_empty() || is_code(w) {
            return length(w);
        }
        if let Some((_, rest)) = w.split_once("://") {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let host = rest[..end].rsplit('@').next().unwrap_or_default();
            return self.host(host);
        }
        // `account@host`, and `account@host:path` as for `scp`.
        if let Some((account, rest)) = w.split_once('@')
            && !account.is_empty()
            && !account.contains(['/', ':'])
        {
            let whole = is_address(rest);
            let (host, path) = rest
                .split_once(':')
                .filter(|_| !whole)
                .unwrap_or((rest, ""));
            let place = format!("{}@{}", self.mark(Class::Account, account), self.host(host));
            return if path.is_empty() {
                place
            } else {
                format!("{place}:{}", self.value(path))
            };
        }
        if is_address(w) {
            return self.mark(Class::Address, w);
        }
        if is_path(w) {
            return self.path(w);
        }
        let host = w.split(':').next().unwrap_or(w);
        if is_domain(host) {
            return self.host(host);
        }
        match self.find(w) {
            Some((at, marker)) if at == (0..w.len()) => marker,
            _ => length(w),
        }
    }

    fn host(&mut self, h: &str) -> String {
        // Without a port. An IPv6 address is in brackets if it has one.
        let bare = h.strip_prefix('[').map_or_else(
            || {
                h.rsplit_once(':')
                    .filter(|(b, _)| !b.contains(':'))
                    .map_or(h, |(b, _)| b)
            },
            |r| r.split(']').next().unwrap_or(r),
        );
        if is_address(bare) {
            return self.mark(Class::Address, bare);
        }
        match self.find(bare) {
            Some((at, marker)) if at == (0..bare.len()) => marker,
            _ => self.mark(Class::Host, bare),
        }
    }

    /// What an AI wrote to a person, word by word.
    pub fn reason(&mut self, text: &str) -> String {
        let mut out = String::new();
        self.words(text, &mut out);
        out
    }

    /// Names can be of several words, so they come first, and then what lies on both sides of one.
    fn words(&mut self, text: &str, out: &mut String) {
        let Some((at, marker)) = self.find(text) else {
            plain_words(text, out);
            return;
        };
        // A name joined to something by a sign, as in `web-2024`, takes all of the word with it.
        let start = text[..at.start].rfind(char::is_whitespace).map_or(0, |i| {
            i + text[i..].chars().next().map_or(1, char::len_utf8)
        });
        let end = text[at.end..]
            .find(char::is_whitespace)
            .map_or(text.len(), |i| at.end + i);
        let signs = |s: &str| s.chars().all(|c| SIGNS.contains(c));
        let (lead, tail) = (&text[start..at.start], &text[at.end..end]);
        let (its, sign) = tail.strip_prefix("'s").map_or(("", tail), |t| ("'s", t));
        self.words(&text[..start], out);
        let lead = if signs(lead) { lead } else { "" };
        let (its, sign) = if signs(sign) { (its, sign) } else { ("", "") };
        push(out, &format!("{lead}{marker}{its}{sign}"));
        self.words(&text[end..], out);
    }
}

/// Signs that may stand before or after a word of a reason.
const SIGNS: &str = ".,;:!?()\"'";

fn push(out: &mut String, w: &str) {
    if !out.is_empty() {
        out.push(' ');
    }
    out.push_str(w);
}

/// The words of a reason that hold no known name.
fn plain_words(text: &str, out: &mut String) {
    for w in text.split_whitespace() {
        let core = w.trim_matches(|c| SIGNS.contains(c));
        let start = w.find(core).unwrap_or(0);
        let plain = !core.is_empty()
            && core.chars().count() <= LONGEST_WORD
            && !is_grouped_code(core)
            && core
                .split(['-', '\'', '’'])
                .all(|p| !p.is_empty() && p.chars().all(char::is_alphabetic) && !no_word(p));
        if plain || (core.is_empty() && w.len() <= 3) || w == "-" {
            push(out, w);
        } else {
            let marked = format!(
                "{}{}{}",
                &w[..start],
                length(core),
                &w[start + core.len()..]
            );
            push(out, &marked);
        }
    }
}

/// `[24 characters]`.
fn length(w: &str) -> String {
    match w.chars().count() {
        1 => "[1 character]".to_owned(),
        n => format!("[{n} characters]"),
    }
}

/// Whether letters alone look made by chance: long, with hardly a vowel.
fn no_word(w: &str) -> bool {
    let n = w.chars().count();
    let vowels = w
        .chars()
        .filter(|c| !c.is_ascii() || "aeiouyAEIOUY".contains(*c))
        .count();
    n >= SHORTEST_MIX && vowels * 6 < n
}

/// Whether it looks like a code in groups, such as `ab2k-9xq4-t7mm-30fh`: letters and digits take turns often, or there
/// are at least four groups, all of one length.
fn is_grouped_code(w: &str) -> bool {
    let groups: Vec<&str> = w.split(|c: char| !c.is_ascii_alphanumeric()).collect();
    let turns = groups
        .iter()
        .flat_map(|g| g.as_bytes().windows(2))
        .filter(|p| p[0].is_ascii_digit() != p[1].is_ascii_digit())
        .count();
    let even = groups.len() >= 4
        && groups[0].len() >= 4
        && groups.iter().all(|g| g.len() == groups[0].len());
    turns >= 3 || even
}

/// Options whose value is a name, or a password by another word than those below.
const CREDENTIALS: &[&str] = &["--access", "--login", "--owner", "--user", "--username"];

/// Whether an option is for a password, a key or a name. It needn't be one that is known.
fn is_credential(option: &str) -> bool {
    const WORDS: &[&str] = &["auth", "cred", "key", "pass", "pwd", "secret", "token"];
    let lower = option.to_ascii_lowercase();
    CREDENTIALS.contains(&option)
        || WORDS.iter().any(|w| lower.contains(w))
        // Too short to look for inside other words, such as `--mapping`.
        || lower.split(['-', '_']).any(|w| matches!(w, "pin" | "otp" | "pw"))
}

/// Whether the word after this one is a password, a key or a name.
fn hides_next(program: &str, option: &str) -> bool {
    // For these, the short options are something else, and a path after them is worth seeing.
    let other = match option {
        "-p" => &["cargo", "cp", "install", "mkdir", "rsync", "tar", "unzip"][..],
        "-u" => &[
            "cp", "diff", "git", "mv", "python", "python3", "rsync", "sort",
        ],
        "-P" | "-U" | "-user" => &[],
        // With a sign of equality it has its value already.
        _ => return option.starts_with('-') && !option.contains('=') && is_credential(option),
    };
    !other.contains(&program)
}

/// Whether what comes after these parts of a path is named after an account.
fn holds_accounts(before: &[&str]) -> bool {
    matches!(
        before,
        [.., "home" | "Users"]
            | [.., "var" | "spool", "mail"]
            | [.., "spool", "cron"]
            | [.., "cron", "crontabs" | "tabs"]
            | [.., "run", "user"]
            | [.., "sudoers.d" | "linger"]
    )
}

/// Whether a word with slashes looks like base64, such as a key, and not like a path: capitals, small letters and digits
/// take turns far more often than in names.
fn is_blob(w: &str) -> bool {
    let kind = |b: u8| match b {
        b'a'..=b'z' => 1,
        b'A'..=b'Z' => 2,
        b'0'..=b'9' => 3,
        _ => 0,
    };
    let inner = w.trim_end_matches('=');
    let pairs = || {
        inner
            .as_bytes()
            .windows(2)
            .map(|p| (kind(p[0]), kind(p[1])))
    };
    // A capital before a small letter starts a word.
    let turns = pairs()
        .filter(|(a, b)| *a != 0 && *b != 0 && a != b && (*a, *b) != (2, 1))
        .count();
    inner.contains('/')
        && inner.len() >= 16
        && inner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/-_".contains(&b))
        // Without capitals, each part is judged by itself.
        && inner.bytes().filter(u8::is_ascii_uppercase).count() >= 3
        && turns >= 4
        && turns * 100 >= pairs().count() * 15
}

/// An IPv4 address inside a name, as in `backup-10.0.0.5` or `ip-10-0-0-5`: where it is, and the address with dots.
fn address_in(p: &str) -> Option<(std::ops::Range<usize>, String)> {
    let digit = |c: Option<char>| c.is_some_and(|c| c.is_ascii_digit());
    p.char_indices()
        .filter(|(i, c)| c.is_ascii_digit() && !digit(p[..*i].chars().next_back()))
        .find_map(|(start, _)| {
            ['.', '-', '_'].iter().find_map(|sign| {
                let mut end = start;
                for n in 0..4 {
                    if n > 0 {
                        p[end..].strip_prefix(*sign)?;
                        end += 1;
                    }
                    let len = p[end..].bytes().take_while(u8::is_ascii_digit).count();
                    p[end..end + len].parse::<u8>().ok()?;
                    end += len;
                }
                let address = p[start..end].replace(*sign, ".");
                Some((start..end, address))
            })
        })
}

/// Words before the end of a file's name that say what kind of file it is, so that `app.test.js` isn't taken for a host.
const MIDDLES: &[&str] = &[
    "bundle",
    "component",
    "config",
    "controller",
    "dist",
    "e2e",
    "iter",
    "min",
    "mock",
    "mocks",
    "module",
    "routes",
    "schema",
    "service",
    "setup",
    "slice",
    "spec",
    "stories",
    "styles",
    "test",
    "tests",
    "types",
    "unit",
    "util",
    "utils",
];

/// The ends of files that have such a word before them.
const SOURCES: &[&str] = &[
    "css", "html", "js", "json", "jsx", "mjs", "mts", "py", "rb", "scss", "toml", "ts", "tsx",
    "yaml", "yml",
];

/// These can also be the end of a host's name, such as `nas.local`. So they only count after one of [`STEMS`].
const ZONES: &[&str] = &["dev", "global", "local", "prod", "production", "style"];

/// What files that differ by the place they are for are called, as in `compose.prod.yml`.
const STEMS: &[&str] = &[
    "app",
    "compose",
    "config",
    "docker-compose",
    "env",
    "index",
    "main",
    "next",
    "package",
    "rollup",
    "settings",
    "tsconfig",
    "values",
    "vite",
    "webpack",
];

/// What is put behind the whole name of a file.
const SUFFIXES: &[&str] = &["backup", "default", "disabled", "old", "orig", "save"];

/// Whether `word`, after `before` and maybe before the end of a file's name, is no part of a host's name.
fn is_middle(before: &str, word: &str, end: Option<&str>) -> bool {
    if ZONES.contains(&word) {
        return before == "env" || (end.is_some() && STEMS.contains(&before));
    }
    MIDDLES.contains(&word) && end.is_some_and(|e| SOURCES.contains(&e))
}

/// The name of a host inside a file's name, as in `shop.example.org.conf`, `old_shop.example.org` or
/// `shop.example.org-old`.
fn host_in(p: &str) -> Option<std::ops::Range<usize>> {
    let mut start = 0;
    for chunk in p.split(|c: char| !(c.is_ascii_alphanumeric() || ".-".contains(c))) {
        if let Some(at) = host_in_chunk(chunk) {
            return Some(start + at.start..start + at.end);
        }
        // The signs that split it are of one byte or more.
        start += chunk.len();
        start += p[start..].chars().next().map_or(0, char::len_utf8);
    }
    None
}

fn host_in_chunk(chunk: &str) -> Option<std::ops::Range<usize>> {
    let mut start = chunk.len() - chunk.trim_start_matches(['.', '-']).len();
    let mut end = chunk.len();
    let mut kind: Option<String> = None;
    while let Some((before, last)) = chunk[start..end].rsplit_once('.') {
        // Of `org-old` and `bak2`, only the letters at the start count.
        let word = last
            .split(|c: char| !c.is_ascii_alphabetic())
            .next()
            .unwrap_or_default();
        let lower = word.to_ascii_lowercase();
        let is_end = ENDS.contains(&lower.as_str());
        if word.len() >= 2
            && !is_end
            && !SUFFIXES.contains(&lower.as_str())
            && !is_middle(before, &lower, kind.as_deref())
        {
            end = start + before.len() + 1 + word.len();
            break;
        }
        end = start + before.len();
        if is_end {
            kind.get_or_insert(lower);
        }
    }
    // Something odd before it, such as two dots, doesn't hide the rest.
    while !is_domain(&chunk[start..end]) {
        start += chunk[start..end].find('.')? + 1;
    }
    Some(start..end)
}

/// Whether a part of a path is one that a person would give, and nothing in it looks like a secret.
fn ordinary(p: &str) -> bool {
    let inner = p.strip_prefix('@').unwrap_or(p);
    p.chars().count() <= LONGEST_PART
        && inner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-+,~#*?".contains(c))
        && !is_token(p)
        && looks_secret(p).is_none()
        && !is_grouped_code(inner)
        && p.split(|c: char| !c.is_ascii_alphanumeric()).all(|w| {
            let digits = w.bytes().filter(u8::is_ascii_digit).count();
            let mixed = digits > 0 && digits < w.len() && w.len() >= SHORTEST_MIX;
            !mixed && !(digits == w.len() && digits >= SHORTEST_MIX - 1) && !no_word(w)
        })
}

/// An IP address, also with a port or the size of a network.
fn is_address(w: &str) -> bool {
    let bare = w.split('/').next().unwrap_or(w);
    bare.parse::<IpAddr>().is_ok() || bare.parse::<std::net::SocketAddr>().is_ok()
}

/// Whether it is written like `git.example.org`.
fn is_domain(w: &str) -> bool {
    let labels: Vec<&str> = w.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !l.starts_with('-')
        })
        && labels
            .last()
            .is_some_and(|l| l.len() >= 2 && l.chars().all(|c| c.is_ascii_alphabetic()))
        && !has_known_end(w)
}

/// Ends of file names that say that a word is a file.
const ENDS: &[&str] = &[
    "bak", "bin", "c", "cfg", "conf", "cpp", "crt", "css", "csv", "db", "deb", "diff", "env",
    "example", "exe", "gif", "go", "gz", "h", "hpp", "html", "ico", "ini", "ipynb", "jar", "java",
    "jpeg", "jpg", "js", "json", "jsonl", "jsx", "key", "kt", "lock", "log", "lua", "md", "mjs",
    "mts", "o", "patch", "pcap", "pdf", "pem", "php", "pid", "png", "proto", "py", "pyc", "rb",
    "rlib", "rpm", "rs", "sample", "scss", "service", "sh", "so", "sock", "socket", "sql",
    "sqlite", "svg", "swift", "tar", "template", "tf", "tgz", "timer", "tmp", "toml", "ts", "tsx",
    "txt", "wasm", "xml", "xz", "yaml", "yml", "zip", "zst",
];

fn has_known_end(w: &str) -> bool {
    w.rsplit_once('.')
        .is_some_and(|(_, end)| ENDS.contains(&end.to_ascii_lowercase().as_str()))
}

/// Folders and files that say that a word is a path from the current folder.
const STARTS: &[&str] = &[
    ".github",
    ".git",
    "app",
    "apps",
    "assets",
    "bin",
    "build",
    "cmd",
    "config",
    "crates",
    "deploy",
    "dist",
    "docs",
    "internal",
    "lib",
    "migrations",
    "node_modules",
    "packages",
    "pkg",
    "public",
    "scripts",
    "src",
    "static",
    "target",
    "templates",
    "test",
    "tests",
    "web",
];

/// Files that go by one name.
const FILES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".dockerignore",
    ".env",
    ".gitignore",
    ".netrc",
    ".npmrc",
    ".profile",
    ".ssh",
    ".zshrc",
    "Dockerfile",
    "LICENSE",
    "Makefile",
    "README",
    "authorized_keys",
    "id_ecdsa",
    "id_ed25519",
    "id_rsa",
    "known_hosts",
];

/// Whether a word is a path. One such as `admin/hunter2` can't be told from a name and a password, so without another
/// sign it isn't.
fn is_path(w: &str) -> bool {
    let first = w.split('/').next().unwrap_or(w);
    let last = w.trim_end_matches('/').rsplit('/').next().unwrap_or(w);
    matches!(first, "" | "." | ".." | "~")
        || (first.starts_with('~') && w.contains('/'))
        || has_known_end(last)
        || FILES.contains(&last)
        || last.starts_with(".env.")
        || (w.contains('/') && STARTS.contains(&first))
}

/// Options that are the same word for many programs, and so say nothing about their values.
const LONG: &[&str] = &[
    "--abort",
    "--access",
    "--add",
    "--all",
    "--all-features",
    "--all-targets",
    "--allow-empty",
    "--amend",
    "--append",
    "--archive",
    "--author",
    "--background",
    "--bare",
    "--base",
    "--bin",
    "--binary",
    "--body",
    "--branch",
    "--build",
    "--build-arg",
    "--cached",
    "--cert",
    "--check",
    "--clean",
    "--clear",
    "--color",
    "--command",
    "--compress",
    "--config",
    "--continue",
    "--copy",
    "--count",
    "--create",
    "--cwd",
    "--data",
    "--data-binary",
    "--data-raw",
    "--date",
    "--debug",
    "--decode",
    "--delete",
    "--depth",
    "--detach",
    "--dev",
    "--diff",
    "--diff-filter",
    "--directory",
    "--dry-run",
    "--edit",
    "--enable",
    "--env",
    "--env-file",
    "--exclude",
    "--exclude-dir",
    "--exec",
    "--extract",
    "--fail",
    "--features",
    "--fetch",
    "--field",
    "--file",
    "--files",
    "--filter",
    "--fix",
    "--fixup",
    "--follow",
    "--force",
    "--force-with-lease",
    "--foreground",
    "--form",
    "--format",
    "--from",
    "--full",
    "--glob",
    "--global",
    "--group",
    "--hard",
    "--head",
    "--header",
    "--help",
    "--hidden",
    "--home",
    "--host",
    "--identity",
    "--ignore",
    "--ignore-case",
    "--image",
    "--include",
    "--init",
    "--input",
    "--insecure",
    "--install",
    "--interactive",
    "--jobs",
    "--jq",
    "--json",
    "--keep",
    "--key",
    "--label",
    "--lib",
    "--limit",
    "--line-number",
    "--link",
    "--list",
    "--local",
    "--location",
    "--locked",
    "--log-level",
    "--login",
    "--manifest-path",
    "--max-count",
    "--max-depth",
    "--max-time",
    "--merge",
    "--message",
    "--method",
    "--mode",
    "--mount",
    "--name",
    "--name-only",
    "--name-status",
    "--net",
    "--network",
    "--no-cache",
    "--no-default-features",
    "--no-deps",
    "--no-edit",
    "--no-fail-fast",
    "--no-ff",
    "--no-install",
    "--no-pager",
    "--no-restart",
    "--no-save",
    "--no-verify",
    "--noprofile",
    "--norc",
    "--now",
    "--numeric",
    "--offline",
    "--oneline",
    "--only",
    "--onto",
    "--open",
    "--opt",
    "--options",
    "--origin",
    "--out",
    "--outdir",
    "--output",
    "--output-format",
    "--owner",
    "--package",
    "--paginate",
    "--parallel",
    "--password",
    "--password-stdin",
    "--patch",
    "--path",
    "--perm",
    "--pid",
    "--porcelain",
    "--port",
    "--prefix",
    "--preserve",
    "--pretty",
    "--privileged",
    "--production",
    "--profile",
    "--progress",
    "--project",
    "--prune",
    "--publish",
    "--pull",
    "--push",
    "--quiet",
    "--raw",
    "--rebase",
    "--recurse-submodules",
    "--recursive",
    "--ref",
    "--registry",
    "--release",
    "--remote",
    "--remove",
    "--remove-orphans",
    "--rename",
    "--repo",
    "--request",
    "--require",
    "--reset",
    "--restart",
    "--retry",
    "--rm",
    "--root",
    "--save",
    "--save-dev",
    "--script",
    "--shell",
    "--short",
    "--show-error",
    "--show-toplevel",
    "--silent",
    "--single-branch",
    "--size",
    "--skip",
    "--soft",
    "--sort",
    "--staged",
    "--stat",
    "--state",
    "--stdin",
    "--strict",
    "--summary",
    "--symbolic-full-name",
    "--system",
    "--tag",
    "--tags",
    "--target",
    "--target-dir",
    "--template",
    "--test",
    "--timeout",
    "--title",
    "--token",
    "--trace",
    "--type",
    "--unset",
    "--unshallow",
    "--update",
    "--upgrade",
    "--upload-file",
    "--url",
    "--user",
    "--username",
    "--verbose",
    "--verify",
    "--version",
    "--volume",
    "--wait",
    "--watch",
    "--workdir",
    "--workspace",
    "--write",
    "--yes",
];

/// Short options that are written together, or have more than one letter.
const SHORT: &[&str] = &[
    "-Rf",
    "-Rn",
    "-XDELETE",
    "-XGET",
    "-XPATCH",
    "-XPOST",
    "-XPUT",
    "-Syu",
    "-aG",
    "-am",
    "-atime",
    "-aux",
    "-av",
    "-avz",
    "-ax",
    "-cf",
    "-cj",
    "-ctime",
    "-cvf",
    "-czf",
    "-czvf",
    "-delete",
    "-depth",
    "-ef",
    "-empty",
    "-exec",
    "-execdir",
    "-fsSL",
    "-ge",
    "-gt",
    "-iname",
    "-ipath",
    "-it",
    "-la",
    "-lah",
    "-lc",
    "-le",
    "-lh",
    "-lt",
    "-ltr",
    "-maxdepth",
    "-mindepth",
    "-mmin",
    "-mtime",
    "-name",
    "-ne",
    "-newer",
    "-nodes",
    "-not",
    "-out",
    "-path",
    "-perm",
    "-print",
    "-print0",
    "-prune",
    "-rf",
    "-rfv",
    "-ri",
    "-rl",
    "-rn",
    "-rnE",
    "-rni",
    "-rv",
    "-sS",
    "-sSL",
    "-sSf",
    "-size",
    "-sf",
    "-subj",
    "-tf",
    "-tlnp",
    "-tulpn",
    "-tvf",
    "-type",
    "-user",
    "-vv",
    "-vvv",
    "-x509",
    "-xdev",
    "-xf",
    "-xjf",
    "-xvf",
    "-xzf",
    "-xzvf",
    "-zcvf",
    "-zxvf",
];

fn is_option(w: &str) -> bool {
    let letter = w.len() == 2 && w.as_bytes()[1].is_ascii_alphabetic();
    letter || LONG.binary_search(&w).is_ok() || SHORT.contains(&w)
}

/// The words that name what a program is to do, for programs that have such.
fn subcommands(program: &str) -> &'static [&'static str] {
    match program {
        "git" => &[
            "add",
            "am",
            "apply",
            "archive",
            "bisect",
            "blame",
            "branch",
            "bundle",
            "cat-file",
            "checkout",
            "cherry-pick",
            "clean",
            "clone",
            "commit",
            "config",
            "credential",
            "diff",
            "fetch",
            "filter-branch",
            "gc",
            "get-url",
            "grep",
            "init",
            "list",
            "log",
            "ls-files",
            "ls-remote",
            "ls-tree",
            "merge",
            "merge-base",
            "mv",
            "notes",
            "pop",
            "prune",
            "pull",
            "push",
            "rebase",
            "reflog",
            "remote",
            "remove",
            "reset",
            "restore",
            "rev-list",
            "rev-parse",
            "revert",
            "rm",
            "set-url",
            "show",
            "stash",
            "status",
            "submodule",
            "switch",
            "tag",
            "update",
            "update-index",
            "worktree",
        ],
        "cargo" => &[
            "add", "audit", "bench", "build", "check", "clean", "clippy", "deny", "doc", "fetch",
            "fmt", "install", "login", "metadata", "new", "nextest", "package", "publish",
            "remove", "run", "search", "test", "tree", "update", "vendor",
        ],
        "npm" | "pnpm" | "yarn" | "bun" => &[
            "add",
            "audit",
            "build",
            "ci",
            "config",
            "dev",
            "exec",
            "get",
            "init",
            "install",
            "lint",
            "link",
            "login",
            "ls",
            "pack",
            "publish",
            "remove",
            "run",
            "run-script",
            "set",
            "start",
            "stop",
            "test",
            "token",
            "uninstall",
            "update",
            "whoami",
        ],
        "docker" | "podman" => &[
            "attach",
            "build",
            "buildx",
            "commit",
            "compose",
            "container",
            "cp",
            "create",
            "down",
            "exec",
            "export",
            "image",
            "images",
            "import",
            "info",
            "inspect",
            "kill",
            "load",
            "login",
            "logout",
            "logs",
            "network",
            "prune",
            "ps",
            "pull",
            "push",
            "restart",
            "rm",
            "rmi",
            "run",
            "save",
            "secret",
            "start",
            "stop",
            "swarm",
            "system",
            "tag",
            "top",
            "up",
            "volume",
        ],
        "kubectl" => &[
            "annotate",
            "apply",
            "attach",
            "config",
            "cp",
            "create",
            "debug",
            "delete",
            "describe",
            "edit",
            "exec",
            "expose",
            "get",
            "label",
            "logs",
            "patch",
            "port-forward",
            "proxy",
            "replace",
            "rollout",
            "run",
            "scale",
            "secret",
            "secrets",
            "set",
            "top",
        ],
        "helm" => &[
            "get",
            "install",
            "list",
            "repo",
            "rollback",
            "status",
            "template",
            "uninstall",
            "upgrade",
        ],
        "systemctl" => &[
            "cat",
            "daemon-reload",
            "disable",
            "edit",
            "enable",
            "is-active",
            "is-enabled",
            "kill",
            "link",
            "list-timers",
            "list-unit-files",
            "list-units",
            "mask",
            "reload",
            "restart",
            "show",
            "start",
            "status",
            "stop",
            "unmask",
        ],
        "loginctl" => &[
            "disable-linger",
            "enable-linger",
            "list-sessions",
            "show-user",
        ],
        "apt" | "apt-get" | "dnf" | "yum" | "apk" | "brew" | "snap" => &[
            "add",
            "autoremove",
            "clean",
            "del",
            "info",
            "install",
            "list",
            "purge",
            "remove",
            "search",
            "show",
            "update",
            "upgrade",
        ],
        "pip" | "pip3" | "pipx" | "uv" | "poetry" | "conda" => &[
            "add",
            "build",
            "config",
            "create",
            "download",
            "freeze",
            "init",
            "install",
            "list",
            "lock",
            "pip",
            "publish",
            "remove",
            "run",
            "show",
            "sync",
            "tool",
            "uninstall",
            "venv",
        ],
        "gh" | "glab" => &[
            "api", "auth", "checkout", "clone", "comment", "create", "delete", "edit", "gist",
            "issue", "list", "login", "merge", "mr", "pr", "release", "repo", "run", "secret",
            "set", "status", "token", "upload", "view", "watch", "workflow",
        ],
        "terraform" | "tofu" => &[
            "apply", "destroy", "fmt", "import", "init", "output", "plan", "show", "state",
            "validate",
        ],
        "aws" => &[
            "cp",
            "ec2",
            "ecr",
            "iam",
            "lambda",
            "ls",
            "mb",
            "rm",
            "s3",
            "s3api",
            "secretsmanager",
            "ssm",
            "sts",
            "sync",
        ],
        "gcloud" => &[
            "auth",
            "compute",
            "config",
            "container",
            "projects",
            "run",
            "secrets",
            "storage",
        ],
        "go" => &[
            "build", "fmt", "generate", "get", "install", "mod", "run", "test", "tidy", "vet",
        ],
        "vault" | "bao" => &[
            "auth", "delete", "kv", "list", "login", "operator", "policy", "put", "read", "status",
            "token", "write",
        ],
        "openssl" => &[
            "dgst", "enc", "genpkey", "genrsa", "pkcs12", "pkey", "rand", "req", "rsa", "s_client",
            "x509",
        ],
        "ip" => &["addr", "link", "neigh", "route"],
        "tmux" => &[
            "attach",
            "kill-session",
            "ls",
            "new",
            "new-session",
            "send-keys",
        ],
        "crontab" | "at" => &[],
        "kh" => &[
            "cancel", "deliver", "folder", "git", "list", "report", "request", "return", "send",
            "ssh", "status", "sudo", "url", "wait", "whoami",
        ],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strict() -> Strict {
        let mut s = Strict::default();
        s.know(Class::Host, "web-1");
        s.know(Class::Account, "agent");
        s.know(Class::Key, "Nightly backup");
        s.know(Class::Ai, "CI bot");
        s.know(Class::Person, "Sam Field");
        s
    }

    #[test]
    fn the_lists_are_in_order() {
        assert!(LONG.is_sorted());
    }

    #[test]
    fn what_is_known_stays_and_the_rest_goes() {
        let mut s = strict();
        for (program, line, want) in [
            (
                "/usr/bin/git",
                "git push --force origin main",
                "push --force [6 characters] [4 characters]",
            ),
            ("/usr/bin/git", "git add Sam", "add [person 1]"),
            (
                "/usr/bin/gh",
                "gh pr create --title 'My change'",
                "pr create --title [9 characters]",
            ),
            (
                "/usr/bin/x",
                "x push --colour=red --color=red",
                "[4 characters] [12 characters] --color=[3 characters]",
            ),
            (
                "/usr/bin/python3",
                "python3 -c 'import os'",
                "-c [9 characters]",
            ),
            (
                "/usr/bin/tar",
                "tar -czf out.tgz /home/agent/app",
                "-czf out.tgz /home/[account 1]/app",
            ),
            (
                "/usr/bin/curl",
                "curl -sS 'https://a:b@git.example.org:8443/x?token=1#y'",
                "-sS [host 1]",
            ),
            (
                "/usr/bin/curl",
                "curl http://web-1/x http://10.0.0.5:80/",
                "[host 2] [address 1]",
            ),
            (
                "/usr/bin/curl",
                "curl git.example.org 10.0.0.5 GIT.example.org:22",
                "[host 1] [address 1] [host 1]",
            ),
            (
                "/usr/bin/scp",
                "scp a.txt agent@web-1:/srv/a",
                "a.txt [account 1]@[host 2]:/srv/a",
            ),
            (
                "/usr/bin/ssh",
                "ssh root@fd00::1",
                "[account 2]@[address 2]",
            ),
            (
                "/usr/bin/smbclient",
                "smbclient -U admin/hunter2",
                "-U [13 characters]",
            ),
            (
                "/usr/bin/mysql",
                "mysql '-p[redacted]' '[redacted]' ''",
                "[12 characters] [redacted] [0 characters]",
            ),
            (
                "/usr/bin/x",
                "x '[host 9]' 'a b' hunter2 -zzz -p",
                "[8 characters] [3 characters] [7 characters] [4 characters] -p",
            ),
        ] {
            assert_eq!(s.args(program, line), want, "{line}");
        }
    }

    #[test]
    fn paths_keep_their_ordinary_parts() {
        let mut s = strict();
        for (path, want) in [
            (
                "/home/agent/.ssh/id_ed25519",
                "/home/[account 1]/.ssh/id_ed25519",
            ),
            ("src/web-1.conf", "src/[host 1].conf"),
            ("/srv/agent-notes/x.md", "/srv/[account 1]-notes/x.md"),
            ("~deploy/x", "~[account 2]/x"),
            ("node_modules/@types/node", "node_modules/@types/node"),
            (
                "/var/lib/3f2a9c81d0e4/data",
                "/var/lib/[12 characters]/data",
            ),
            ("/tmp/ghp_abcdefgh", "/tmp/[12 characters]"),
            ("/tmp/hunter2024", "/tmp/[10 characters]"),
            ("/tmp/password=x", "/tmp/[10 characters]"),
            ("/tmp/[host 2]/é", "/tmp/[8 characters]/[1 character]"),
            ("/etc/nginx/git.example.org/x", "/etc/nginx/[host 2]/x"),
            ("/tmp/XkQzPwLmRt", "/tmp/[10 characters]"),
            ("/tmp/ab2k-9xq4-t7mm-30fh", "/tmp/[19 characters]"),
            ("/tmp/abek-oxqa-tamm-ofuh", "/tmp/[19 characters]"),
            (
                "/opt/linux-x86_64/v0.2.0-beta.4",
                "/opt/linux-x86_64/v0.2.0-beta.4",
            ),
        ] {
            assert_eq!(s.path(path), want);
        }
        let long = "a-".repeat(21);
        assert_eq!(s.path(&long), "[42 characters]");
        assert_eq!(s.program("/usr/bin/agent"), "/usr/bin/agent");
        assert_eq!(
            s.program("/usr/local/bin/agent"),
            "/usr/local/bin/[account 1]"
        );
    }

    #[test]
    fn names_in_paths_become_markers_too() {
        let mut s = strict();
        for (path, want) in [
            ("/home/alice/notes.txt", "/home/[account 1]/notes.txt"),
            ("/mnt/old/home/Alice/x.md", "/mnt/old/home/[account 1]/x.md"),
            ("/Users/bob", "/Users/[account 2]"),
            ("/var/mail/bob", "/var/mail/[account 2]"),
            ("/run/user/1000/bus", "/run/user/[account 3]/bus"),
            ("/home/*/x", "/home/*/x"),
            ("src/home/index.html", "src/home/index.html"),
            (
                "/etc/nginx/shop.example.org.conf",
                "/etc/nginx/[host 1].conf",
            ),
            ("shop.example.org.log.gz", "[host 1].log.gz"),
            ("/srv/old_shop.example.org_2", "/srv/old_[host 1]_2"),
            ("/srv/.shop.example.org.swp", "/srv/.[host 2]"),
            ("10.0.0.5.log", "[address 1].log"),
            ("/srv/backup-10.0.0.5/x", "/srv/backup-[address 1]/x"),
            ("/srv/ip-10-0-0-5", "/srv/ip-[address 1]"),
            ("db_10_0_0_5.sql", "db_[address 1].sql"),
            ("/srv/www/myshop.dev/", "/srv/www/[host 3]/"),
            ("/etc/nas.local", "/etc/[host 4]"),
            ("/etc/nas.local.conf", "/etc/[host 4].conf"),
            ("/srv/acme.prod/x", "/srv/[host 5]/x"),
            ("/srv/shop.example.org-old/x", "/srv/[host 1]-old/x"),
            ("/srv/shop.example.org.bak2", "/srv/[host 1].bak2"),
            ("/srv/shop.example.org.log.1", "/srv/[host 1].log.1"),
            ("/etc/shop.example.org.conf.d/x", "/etc/[host 1].conf.d/x"),
            ("/srv/a..shop.example.org", "/srv/a..[host 1]"),
            ("/home//alice/x", "/home//[account 1]/x"),
            ("/home/./alice/x", "/home/./[account 1]/x"),
            ("../../home/alice/x", "../../home/[account 1]/x"),
            ("/home/bob/../alice", "/home/[account 2]/../[account 1]"),
            ("./../home/alice", "./../home/[account 1]"),
            ("x/../../home/alice", "x/../../home/[account 1]"),
            ("~/../alice/x", "~/../[account 1]/x"),
            ("~/x/y", "~/x/y"),
            // And these are none.
            ("../src/x.rs", "../src/x.rs"),
            ("src/app.module.test.ts", "src/app.module.test.ts"),
            ("src/user.service.ts", "src/user.service.ts"),
            ("compose.prod.yml", "compose.prod.yml"),
            ("/srv/x/.env.local", "/srv/x/.env.local"),
            ("/etc/nginx/nginx.conf.old", "/etc/nginx/nginx.conf.old"),
            ("/usr/lib/libssl.so.1.1", "/usr/lib/libssl.so.1.1"),
            ("/usr/bin/python3.11-config", "/usr/bin/python3.11-config"),
            ("web/jquery.min.js", "web/jquery.min.js"),
            ("logs/2026-12-25-01.log", "logs/2026-12-25-01.log"),
        ] {
            assert_eq!(s.path(path), want, "{path}");
        }
    }

    #[test]
    fn a_value_that_is_written_like_a_path_is_hidden() {
        let mut s = strict();
        for (line, want) in [
            ("x --password=/quietriver", "--password=[11 characters]"),
            (
                "x --token /quietriver a.txt",
                "--token [11 characters] a.txt",
            ),
            (
                "x --api-key /quietriver --passphrase /quietriver -authtoken /quietriver",
                "[9 characters] [11 characters] [12 characters] [11 characters] [10 characters] [11 characters]",
            ),
            ("x --key=/quietriver a.txt", "--key=[11 characters] a.txt"),
            ("x --secret=/quietriver", "[20 characters]"),
            (
                "x --secret -- /quietriver /srv",
                "[8 characters] -- [11 characters] /srv",
            ),
            (
                "x --pin /quietriver --mapping /srv",
                "[5 characters] [11 characters] [9 characters] /srv",
            ),
            ("x -p /hunter2", "-p [8 characters]"),
            ("x -p ./hunter2", "-p [9 characters]"),
            ("x -u agent /srv", "-u [account 1] /srv"),
            ("x --user --verbose /srv", "--user --verbose /srv"),
            ("x '--password=[redacted]'", "--password=[redacted]"),
            (
                "x /wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "[41 characters]",
            ),
        ] {
            assert_eq!(s.args("/usr/bin/x", line), want, "{line}");
        }
        assert_eq!(
            s.args("/usr/bin/mkdir", "mkdir -p a/b.d ./c"),
            "-p [5 characters] ./c"
        );
        for path in [
            "/srv/projects/Shop2/src/UserController",
            "/usr/lib/python3/dist-packages/OpenSSL",
            "/opt/Node18/lib/HTTPClient/v2",
        ] {
            assert_eq!(s.path(path), path);
        }
    }

    #[test]
    fn random_keys_with_slashes_show_next_to_nothing() {
        const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = strict();
        let mut x: u64 = 88_172_645_463_325_252;
        let (mut shown, all) = (0, 20_000);
        for _ in 0..all {
            let mut v = String::from("/");
            for _ in 0..39 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                v.push(char::from(ABC[usize::try_from(x >> 20 & 63).unwrap()]));
            }
            let out = s.args("/usr/bin/x", &format!("x {v}"));
            shown += usize::from(!out.starts_with('['));
        }
        // One in a thousand would be 20.
        assert!(shown < 20, "{shown} of {all}");
    }

    #[test]
    fn a_reason_keeps_its_plain_words() {
        let mut s = strict();
        for (text, want) in [
            (
                "Sam asked me to restart web-1, it's stuck.",
                "[person 1] asked me to restart [host 1], it's stuck.",
            ),
            (
                "I need the nightly  backup key for (CI Bot's) run",
                "I need the nightly backup key for ([ai 1]'s) run",
            ),
            ("use Nightly backup: hunter2", "use [key 1]: [7 characters]"),
            (
                "the field is empty, Field isn't",
                "the field is empty, [person 1] isn't",
            ),
            ("web-1-old and x.web-1", "[host 1] and [host 1]"),
            (
                "a well-known bug - see src/x.rs",
                "a well-known bug - see [8 characters]",
            ),
            ("correct-horse-battery-staple", "[28 characters]"),
            ("abek-oxqa-tamm-ofuh", "[19 characters]"),
            ("Wartung für den Server", "Wartung für den Server"),
        ] {
            assert_eq!(s.reason(text), want);
        }
        assert_eq!(
            s.given()[..2],
            [
                ("[host 1]".into(), "web-1".into()),
                ("[key 1]".into(), "nightly backup".into())
            ]
        );
    }
}
