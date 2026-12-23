//! Notes and command lines, made safe to store (issue 4, decision 0005).
//!
//! An agent's "didn't work" note can carry a secret it pasted in: a header, a URL with a password
//! in it, a flag from a command line. So can the arguments of a program it starts. [`redact_note`]
//! and [`redact_args`] remove the common shapes. They err towards removing too much, and they
//! cannot recognise a value with no such shape.

use crate::secretlike::is_token;

/// What replaces a secret.
pub const MARK: &str = "[redacted]";

/// Name parts that mark a flag, a header or a `name=value` pair as secret.
const SECRET_WORDS: &[&str] = &[
    "pass",
    "pwd",
    "secret",
    "token",
    "key",
    "auth",
    "cred",
    "cookie",
    "session",
    "private",
    "bearer",
    "signature",
    "sig",
];

/// Headers whose whole value is a secret.
const SECRET_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-vault-token",
    "private-token",
    "x-access-token",
];

/// A one-line note (a "didn't work" report) with the known secret shapes removed. The note is
/// prose, split into words on single spaces: secret-looking flags and the word after them, a
/// header name such as `Authorization:` and its value, `name=value` pairs, URL passwords, and the
/// word after `Bearer`, `Basic`, `token` or `Digest`.
#[must_use]
pub fn redact_note(note: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut redact_next = false;
    let note = json(note);
    for w in note.split(' ') {
        let lower = w.to_ascii_lowercase();
        if redact_next && !w.is_empty() {
            // `Authorization: Bearer x` keeps its scheme word; the word after it goes.
            if matches!(lower.as_str(), "bearer" | "basic" | "token" | "digest") {
                out.push(w.to_owned());
                continue;
            }
            out.push(MARK.to_owned());
            // `--no-auth --password x`: the word that was taken for a value may be a flag itself.
            redact_next = flag(w, false).1;
            continue;
        }
        if let Some(name) = lower.strip_suffix(':')
            && (SECRET_HEADERS.contains(&name) || (is_header_name(name) && is_secret_name(name)))
        {
            out.push(w.to_owned());
            redact_next = true;
            continue;
        }
        let (arg, next) = flag(w, false);
        redact_next = next;
        out.push(inline(&arg));
    }
    bearer(&out.join(" "))
}

fn is_secret_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    SECRET_WORDS.iter().any(|w| n.contains(w))
}

/// Programs whose `-p` is no password, such as a port or "make parents".
const PLAIN_P: &[&str] = &[
    "mkdir", "cp", "ssh", "docker", "podman", "install", "ps", "tar", "cargo", "patch", "git",
    "read", "node", "lsof", "nc", "nmap",
];

/// Programs that take a password after `-p` once `login` was among their words.
const LOGIN_P: &[&str] = &["docker", "podman"];

/// The file name of a program, without quotes around it.
fn program(word: &str) -> &str {
    let w = word.trim_matches(QUOTES);
    w.rsplit('/').next().unwrap_or(w)
}

const QUOTES: [char; 3] = ['"', '\'', '`'];

/// What the next word is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Next {
    Plain,
    /// A secret.
    Secret,
    /// `user:password`, as after curl's `-u`.
    User,
}

/// A program's arguments, its own name first, with the known secret shapes removed. An argument with spaces in it is
/// taken as a shell's command line, as after `sh -c`.
#[must_use]
pub fn redact_args(args: &[String]) -> Vec<String> {
    let mut args = args.iter();
    let Some(name) = args.next() else {
        return Vec::new();
    };
    let mut plain_p = PLAIN_P.contains(&program(name));
    let mut out = vec![command_line(name)];
    let mut next = Next::Plain;
    for a in args {
        let a = &json(a);
        plain_p &= a != "login" || !LOGIN_P.contains(&program(name));
        let (text, after) = if next == Next::Plain && a.contains(char::is_whitespace) {
            let whole = inline(a);
            // A header as one argument loses all of its value.
            let is_header = whole.ends_with(MARK) && header(a);
            (if is_header { whole } else { command_line(a) }, Next::Plain)
        } else {
            word(a, next, plain_p)
        };
        out.push(text);
        next = after;
    }
    out
}

/// Splits off a flag that a header may be joined to, with the quote behind it.
fn header_flag(a: &str) -> (&str, &str) {
    let rest = ["--header=", "--proxy-header=", "-H"]
        .iter()
        .find_map(|f| a.strip_prefix(f))
        .map_or(a, |r| r.trim_start_matches(QUOTES));
    a.split_at(a.len() - rest.len())
}

fn header(a: &str) -> bool {
    header_flag(a)
        .1
        .split_once(':')
        .is_some_and(|(n, _)| is_header_name(&n.trim().to_ascii_lowercase()))
}

/// One word of a command line.
fn word(w: &str, is: Next, plain_p: bool) -> (String, Next) {
    let bare = w.trim_start_matches(QUOTES);
    let (arg, secret) = flag(bare, plain_p);
    let after = if secret {
        Next::Secret
    } else if matches!(bare, "-u" | "--user") {
        Next::User
    } else {
        Next::Plain
    };
    match is {
        // What was taken for a value may be a flag itself, as in `--no-auth --password x`.
        Next::Secret => return (MARK.to_owned(), after),
        Next::User => {
            if let Some((user, _)) = w.split_once(':') {
                return (format!("{user}:{MARK}"), Next::Plain);
            }
        }
        Next::Plain => {}
    }
    if let Some((user, _)) = bare
        .strip_prefix("--user=")
        .or_else(|| bare.strip_prefix("-u"))
        .and_then(|v| v.split_once(':'))
    {
        let flag = &bare[..bare.len() - bare.trim_start_matches("--user=").len()];
        let flag = if flag.is_empty() { "-u" } else { flag };
        return (format!("{flag}{user}:{MARK}"), after);
    }
    let quotes = &w[..w.len() - bare.len()];
    (format!("{quotes}{}", tokens(&inline(&arg))), after)
}

/// A shell's command line. A hidden value in quotes is hidden up to the closing one.
fn command_line(text: &str) -> String {
    let text = &json(text);
    let mut out = String::with_capacity(text.len());
    let mut next = Next::Plain;
    let mut quote: Option<char> = None;
    let mut hiding = false;
    // Whether the next word names a program, and whether the last one that did takes a plain `-p`.
    let (mut names, mut plain_p) = (true, false);
    let mut may_login = false;
    for piece in text.split_inclusive(char::is_whitespace) {
        let w = piece.trim_end_matches(char::is_whitespace);
        let space = &piece[w.len()..];
        if w.is_empty() {
            if !hiding {
                out.push_str(space);
            }
            continue;
        }
        let before = quote;
        for c in w.chars().filter(|c| QUOTES.contains(c)) {
            quote = match quote {
                None => Some(c),
                Some(q) if q == c => None,
                q => q,
            };
        }
        if hiding {
            hiding = quote.is_some();
            if !hiding {
                out.push_str(space);
            }
            continue;
        }
        if names && next == Next::Plain && !w.contains('=') && !matches!(w, "sudo" | "env" | "exec")
        {
            plain_p = PLAIN_P.contains(&program(w));
            may_login = LOGIN_P.contains(&program(w));
            names = false;
        }
        let bare = w.trim_matches(QUOTES);
        plain_p &= !may_login || bare != "login";
        let bare = header_flag(bare).1.to_ascii_lowercase();
        let scheme = matches!(bare.as_str(), "bearer" | "basic" | "token" | "digest");
        let is_name = bare.strip_suffix(':').is_some_and(|n| {
            SECRET_HEADERS.contains(&n) || (is_header_name(n) && is_secret_name(n))
        });
        let (shown, after) = if (scheme && next == Next::Secret) || (is_name && next == Next::Plain)
        {
            (w.to_owned(), Next::Secret)
        } else {
            let (s, a) = word(w, next, plain_p);
            (s, if scheme { Next::Secret } else { a })
        };
        // `password=x;` hides the `;` too, so the end is looked for in what was there.
        if matches!(w, "&&" | "||" | "|" | "&") || w.ends_with(';') || space == "\n" {
            names = true;
        }
        hiding = shown.contains(MARK) && !w.contains(MARK) && before.is_none() && quote.is_some();
        out.push_str(&shown);
        if !hiding {
            out.push_str(space);
        }
        next = after;
    }
    out
}

/// Removes known kinds of tokens and what looks like a generated key.
fn tokens(a: &str) -> String {
    if a.contains("-----BEGIN") {
        return MARK.to_owned();
    }
    let ends =
        |c: char| c.is_whitespace() || QUOTES.contains(&c) || ",;()/:=&?@<>|{}[]$\\".contains(c);
    let mut out = String::with_capacity(a.len());
    for piece in a.split_inclusive(ends) {
        let w = piece.trim_end_matches(ends);
        out.push_str(if is_token(w) { MARK } else { w });
        out.push_str(&piece[w.len()..]);
    }
    if out == a && is_base64(a) {
        return MARK.to_owned();
    }
    out
}

/// Whether this is a longer piece of base64 with a `/` in it, and not a path.
fn is_base64(a: &str) -> bool {
    a.len() >= 24
        && !a.starts_with('/')
        && a.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
        && a.bytes().any(|c| c.is_ascii_uppercase())
        && a.bytes().any(|c| c.is_ascii_lowercase())
        && a.bytes().any(|c| c.is_ascii_digit())
}

/// Handles a flag. Returns the argument, and whether the next argument is the flag's value.
fn flag(a: &str, plain_p: bool) -> (String, bool) {
    if let Some(long) = a.strip_prefix("--") {
        if let Some((name, _)) = long.split_once('=') {
            if is_secret_name(name) {
                return (format!("--{name}={MARK}"), false);
            }
            return (a.to_owned(), false);
        }
        return (a.to_owned(), is_secret_name(long));
    }
    if let Some(short) = a.strip_prefix('-') {
        // `-p` and `-P` are passwords for mysql, sshpass, redis-cli and others; `-u user:pass`
        // and `--user` are curl's. `-pSECRET` carries the value inline.
        match short.as_bytes() {
            [b'p' | b'P', ..] if plain_p => {}
            [b'p' | b'P'] => return (a.to_owned(), true),
            [b'p', b'=', ..] => return (format!("-p={MARK}"), false),
            [b'p', ..] if !short.contains('=') && !short.starts_with("print") => {
                return (format!("-p{MARK}"), false);
            }
            _ => {}
        }
    }
    (a.to_owned(), false)
}

/// Redacts inside one argument: headers, `name=value` pairs, bearer and basic tokens, URL
/// passwords.
fn inline(a: &str) -> String {
    // A header, as given to `curl -H` or `wget --header`.
    let (before, rest) = header_flag(a);
    if let Some((name, _)) = rest.split_once(':') {
        let n = name.trim().to_ascii_lowercase();
        if SECRET_HEADERS.contains(&n.as_str()) || (is_header_name(&n) && is_secret_name(&n)) {
            return format!("{before}{}: {MARK}", name.trim());
        }
    }
    let s = url_password(a);
    let s = bearer(&s);
    pairs(&s)
}

fn is_header_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// `scheme://user:password@host` becomes `scheme://user:[redacted]@host`.
fn url_password(a: &str) -> String {
    let mut out = String::with_capacity(a.len());
    let mut rest = a;
    while let Some(i) = rest.find("://") {
        let (head, tail) = rest.split_at(i + 3);
        out.push_str(head);
        let end = tail
            .find(|c: char| c == '/' || c == '?' || c == '#' || c.is_whitespace())
            .unwrap_or(tail.len());
        let authority = &tail[..end];
        if let Some(at) = authority.rfind('@') {
            let userinfo = &authority[..at];
            match userinfo.split_once(':') {
                Some((user, _)) => out.push_str(&format!("{user}:{MARK}")),
                None => out.push_str(MARK),
            }
            out.push_str(&authority[at..]);
        } else {
            out.push_str(authority);
        }
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// `Bearer x`, `Basic x` and `token x` lose their `x`.
fn bearer(a: &str) -> String {
    let words: Vec<&str> = a.split(' ').collect();
    let mut out: Vec<String> = Vec::with_capacity(words.len());
    let mut redact = false;
    for w in words {
        if redact && !w.is_empty() {
            out.push(MARK.to_owned());
            redact = false;
            continue;
        }
        let l = w.to_ascii_lowercase();
        redact = matches!(l.as_str(), "bearer" | "basic" | "token" | "digest");
        out.push(w.to_owned());
    }
    out.join(" ")
}

/// In `a=b&secret=c` or `PASSWORD=c`, values with secret-looking names are removed.
fn pairs(a: &str) -> String {
    let mut out = String::with_capacity(a.len());
    let mut seg_start = 0;
    // Split on separators that end a value: & ; , whitespace.
    for (i, c) in a.char_indices() {
        if matches!(c, '&' | ';' | ',' | ' ' | '?') {
            out.push_str(&pair(&a[seg_start..i]));
            out.push(c);
            seg_start = i + c.len_utf8();
        }
    }
    out.push_str(&pair(&a[seg_start..]));
    out
}

fn pair(seg: &str) -> String {
    if let Some((name, value)) = seg.split_once('=')
        && !value.is_empty()
    {
        // The name is the last word before `=`, so `-Dapi.key=x` and `env TOKEN=x` both match.
        let bare = name.rsplit(['.', '-', '/', ':']).next().unwrap_or(name);
        if is_secret_name(bare) || is_secret_name(name) {
            return format!("{name}={MARK}");
        }
        // As in `--from-literal=password=x`.
        return format!("{name}={}", pair(value));
    }
    seg.to_owned()
}

/// Where a quoted text ends that begins at the start of `s`, and the length of the quote that closes it. The quotes have
/// `slashes` backslashes before them, as JSON in a shell's double quotes has. Those inside have more.
fn quoted(s: &str, quote: char, slashes: usize) -> Option<(usize, usize)> {
    let mut run = 0;
    for (i, c) in s.char_indices() {
        if c == quote && run % (2 * (slashes + 1)) == slashes {
            return Some((i - slashes, slashes + 1));
        }
        run = if c == '\\' { run + 1 } else { 0 };
    }
    None
}

/// The values with secret-looking names in JSON, anywhere in a text: `{"password": "x"}`.
fn json(a: &str) -> String {
    let mut out = String::with_capacity(a.len());
    // What is copied, and where the next quote is looked for.
    let (mut copied, mut at) = (0, 0);
    while let Some(i) = a[at..].find(['"', '\'']).map(|i| at + i) {
        let quote = if a.as_bytes()[i] == b'"' { '"' } else { '\'' };
        let slashes = i - a[..i].trim_end_matches('\\').len();
        at = i + 1;
        let Some((end, close)) = quoted(&a[at..], quote, slashes) else {
            continue;
        };
        let name = &a[at..at + end];
        let rest = &a[at + end + close..];
        let is_name = name.len() <= 64
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_. ".contains(&c));
        let value = rest.trim_start().strip_prefix(':').map(str::trim_start);
        let Some(value) = value.filter(|_| is_name && is_secret_name(name)) else {
            continue;
        };
        let from = a.len() - value.len();
        let mark = &a[i - slashes..=i];
        let length = if let Some(v) = value.strip_prefix(mark) {
            let to = quoted(v, quote, slashes).map_or(v.len(), |(e, c)| e + c);
            mark.len() + to
        } else if value.starts_with('[') {
            value.find(']').map_or(value.len(), |e| e + 1)
        } else {
            let ends = |c: char| c.is_whitespace() || ",}]".contains(c) || QUOTES.contains(&c);
            let word = value.find(ends).unwrap_or(value.len());
            // An object's own names are looked at next.
            if value.starts_with('{') || matches!(&value[..word], "" | "true" | "false" | "null") {
                continue;
            }
            word
        };
        out.push_str(&a[copied..from]);
        out.push_str(&format!("{mark}{MARK}{mark}"));
        copied = from + length;
        at = copied;
    }
    out.push_str(&a[copied..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> String {
        let a: Vec<String> = a.iter().map(|a| (*a).to_owned()).collect();
        redact_args(&a).join(" | ")
    }

    #[test]
    fn ordinary_commands_stay_readable() {
        for a in [
            &["mkdir", "-p", "/srv/app/v2"][..],
            &["/usr/bin/ssh", "-p", "2222", "host.example"],
            &["docker", "run", "-p80:80", "nginx:1.27"],
            &["git", "commit", "-m", "Fix the login page"],
            &[
                "bash",
                "-c",
                "cd /srv && mkdir -p a/b; cp -p x y | tee log2",
            ],
            &[
                "/usr/bin/python3.11",
                "-m",
                "pytest",
                "tests/test_api.py::test_one",
            ],
            &["cat", "/home/ai/project-2026/crates/server/src/main_3.rs"],
        ] {
            assert_eq!(args(a), a.join(" | "));
        }
    }

    #[test]
    fn secrets_in_arguments_go() {
        for (a, want) in [
            (
                &["mysql", "-phunter2", "-u", "root"][..],
                "mysql | -p[redacted] | -u | root",
            ),
            (&["mysql", "-p", "hunter2"], "mysql | -p | [redacted]"),
            (&["x", "--password", "a b"], "x | --password | [redacted]"),
            (
                &["x", "--no-auth", "--password", "hunter2"],
                "x | --no-auth | [redacted] | [redacted]",
            ),
            (
                &["curl", "-u", "sam:hunter2", "h"],
                "curl | -u | sam:[redacted] | h",
            ),
            (&["curl", "-usam:hunter2"], "curl | -usam:[redacted]"),
            (
                &["curl", "--user=sam:hunter2"],
                "curl | --user=sam:[redacted]",
            ),
            (
                &["curl", "-H", "X-Api-Key: a b c"],
                "curl | -H | X-Api-Key: [redacted]",
            ),
            (
                &["curl", "https://sam:pw@h/x"],
                "curl | https://sam:[redacted]@h/x",
            ),
            (
                &["env", "DB_PASSWORD=hunter2", "x"],
                "env | DB_PASSWORD=[redacted] | x",
            ),
            (
                &["login", "ghp_16C7e42F292c6912E7710c838347Ae178B4a"],
                "login | [redacted]",
            ),
            (
                &["x", "https://h/?q=s3cr3tV4lue9aBcDeFgHiJkL&n=1"],
                "x | https://h/?q=[redacted]&n=1",
            ),
            (
                &["curl", "-d", r#"{"password":"hunter2","n":1}"#, "h"],
                r#"curl | -d | {"password":"[redacted]","n":1} | h"#,
            ),
            (
                &["curl", "-d", r#"{"n": 1, "api_key" : "a \"b\" c", "x": 2}"#],
                r#"curl | -d | {"n": 1, "api_key" : "[redacted]", "x": 2}"#,
            ),
            (
                &[
                    "x",
                    r#"{"auth":{"user":"sam","pin":1,"pass":12345},"tokens":["a","b"]}"#,
                ],
                r#"x | {"auth":{"user":"sam","pin":1,"pass":"[redacted]"},"tokens":"[redacted]"}"#,
            ),
            (
                &["x", r#"{"password":"cut of"#],
                r#"x | {"password":"[redacted]""#,
            ),
            (
                &["docker", "login", "-u", "sam", "-p", "hunter2", "h"],
                "docker | login | -u | sam | -p | [redacted] | h",
            ),
            (
                &["/usr/bin/podman", "login", "-phunter2"],
                "/usr/bin/podman | login | -p[redacted]",
            ),
            (
                &["docker", "login", "-p=hunter2"],
                "docker | login | -p=[redacted]",
            ),
            (
                &["docker", "run", "-p", "80:80", "web"],
                "docker | run | -p | 80:80 | web",
            ),
            (
                &[
                    "kubectl",
                    "create",
                    "secret",
                    "--from-literal=password=hunter2",
                ],
                "kubectl | create | secret | --from-literal=password=[redacted]",
            ),
            (
                &["helm", "--set=db.password=hunter2,db.name=x"],
                "helm | --set=db.password=[redacted],db.name=x",
            ),
            (
                &["curl", "--header=X-Api-Key: hunter2 b"],
                "curl | --header=X-Api-Key: [redacted]",
            ),
            (
                &["curl", "-HX-Api-Key:hunter2"],
                "curl | -HX-Api-Key: [redacted]",
            ),
            (
                &["curl", "--header=Accept: text/plain"],
                "curl | --header=Accept: text/plain",
            ),
            (
                &["x", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYKEY1"],
                "x | [redacted]",
            ),
        ] {
            assert_eq!(args(a), want);
        }
    }

    #[test]
    fn secrets_in_a_shells_command_line_go() {
        for (line, want) in [
            (
                "mysql -phunter2 -e 'select 1'",
                "mysql -p[redacted] -e 'select 1'",
            ),
            ("mysql -p'two words' db", "mysql -p[redacted] db"),
            (
                "export TOKEN=\"two words\"; ls -p",
                "export TOKEN=[redacted] ls -p",
            ),
            (
                "x --password \"a b c\" --next",
                "x --password [redacted] --next",
            ),
            (
                "curl -H \"Authorization: Bearer abc\" https://h",
                "curl -H \"Authorization: Bearer [redacted] https://h",
            ),
            (
                "echo hi\nsshpass -p abc ssh h",
                "echo hi\nsshpass -p [redacted] ssh h",
            ),
            (
                "FOO=1 mkdir -p a && mysql -p abc",
                "FOO=1 mkdir -p a && mysql -p [redacted]",
            ),
            ("curl -u 'sam:a b' h", "curl -u 'sam:[redacted] h"),
            (
                r#"curl -d '{"password": "two words"}' h"#,
                r#"curl -d '{"password": "[redacted]"}' h"#,
            ),
            (
                r#"curl -d "{\"password\": \"a b\"}" h"#,
                r#"curl -d "{\"password\": \"[redacted]\"}" h"#,
            ),
            (
                "docker run -p 80:80 web; docker login -p hunter2 h",
                "docker run -p 80:80 web; docker login -p [redacted] h",
            ),
            (
                "curl --header=\"X-Api-Key: hunter2\" h",
                "curl --header=\"X-Api-Key: [redacted] h",
            ),
        ] {
            assert_eq!(
                args(&["sh", "-c", line]),
                format!("sh | -c | {want}"),
                "{line}"
            );
        }
    }

    #[test]
    fn a_flag_taken_for_a_value_still_counts_in_a_note() {
        assert_eq!(
            redact_note("tried --no-auth --password hunter2 twice"),
            "tried --no-auth [redacted] [redacted] twice"
        );
    }
}
