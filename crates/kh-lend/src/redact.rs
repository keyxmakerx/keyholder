//! Notes, made safe to store (issue 4).
//!
//! An agent's "didn't work" note can carry a secret it pasted in: a header, a URL with a password
//! in it, a flag from a command line. [`redact_note`] removes the common shapes. It errs towards
//! removing too much, and it cannot recognise a value with no such shape.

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
    for w in note.split(' ') {
        let lower = w.to_ascii_lowercase();
        if redact_next && !w.is_empty() {
            // `Authorization: Bearer x` keeps its scheme word; the word after it goes.
            if matches!(lower.as_str(), "bearer" | "basic" | "token" | "digest") {
                out.push(w.to_owned());
                continue;
            }
            out.push(MARK.to_owned());
            redact_next = false;
            continue;
        }
        if let Some(name) = lower.strip_suffix(':')
            && (SECRET_HEADERS.contains(&name) || (is_header_name(name) && is_secret_name(name)))
        {
            out.push(w.to_owned());
            redact_next = true;
            continue;
        }
        let (arg, next) = flag(w);
        redact_next = next;
        out.push(inline(&arg));
    }
    bearer(&out.join(" "))
}

fn is_secret_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    SECRET_WORDS.iter().any(|w| n.contains(w))
}

/// Handles a flag. Returns the argument, and whether the next argument is the flag's value.
fn flag(a: &str) -> (String, bool) {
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
            [b'p' | b'P'] => return (a.to_owned(), true),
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
    if let Some((name, _)) = a.split_once(':') {
        let n = name.trim().to_ascii_lowercase();
        if SECRET_HEADERS.contains(&n.as_str()) || (is_header_name(&n) && is_secret_name(&n)) {
            return format!("{}: {MARK}", name.trim());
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
    }
    seg.to_owned()
}
