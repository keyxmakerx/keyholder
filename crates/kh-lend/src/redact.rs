//! Command lines, made safe to store (issue 4).
//!
//! A command line can carry a secret: `curl -H "Authorization: Bearer …"`, `mysql -pPASSWORD`, a
//! URL with a password in it, or the lent value pasted in by the agent. Two passes remove them:
//!
//! - [`redact_patterns`] knows the common shapes: secret-looking flags and their values, auth
//!   headers, `name=value` pairs with secret-looking names, bearer and basic tokens, and the
//!   password part of a URL. It runs before the read, when the value is not yet known.
//! - [`redact_full`] also removes the value returned by the read, and its base64, hex and URL
//!   encodings. Keyholder's own vault token cannot read values, so this read's value is the only
//!   one it can compare against.
//!
//! Redaction errs towards removing too much. The stored line is for a person to recognise the
//! command; the SHA-256 of the exact command is kept for matching.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use kh_core::text::{AiText, TextField};
use sha2::{Digest, Sha256};

use crate::error::LendError;

/// What replaces a secret.
pub const MARK: &str = "[redacted]";

/// The most arguments a command may have.
pub const MAX_ARGS: usize = 256;

/// The shortest value that is matched inside a command line. A shorter value would match by
/// chance all over the line, so a command line read with one is stored as [`MARK`] alone.
pub const MIN_MATCH_LEN: usize = 4;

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

/// A command as the agent sent it, validated.
#[derive(Debug, Clone)]
pub struct Command {
    args: Vec<String>,
    sha256: [u8; 32],
}

impl Command {
    /// Validates `argv`: each argument, in its quoted form, must pass the command-line text rules,
    /// and the whole line must fit.
    ///
    /// # Errors
    ///
    /// [`LendError::InvalidText`] naming the argument, or [`LendError::BadInput`].
    pub fn new(argv: &[String]) -> Result<Self, LendError> {
        if argv.is_empty() || argv.len() > MAX_ARGS {
            return Err(LendError::BadInput("argv must have 1 to 256 arguments"));
        }
        let mut total = 0usize;
        for (i, a) in argv.iter().enumerate() {
            if a.is_empty() {
                return Err(LendError::BadInput("an argument in argv is empty"));
            }
            let q = quote(a);
            AiText::new(TextField::CommandLine, &q).map_err(|error| LendError::InvalidText {
                error,
                argv_index: Some(i),
            })?;
            total += q.chars().count() + usize::from(i > 0);
        }
        if total > TextField::CommandLine.max_chars() {
            return Err(LendError::BadInput(
                "the command line is over 2000 characters",
            ));
        }
        let encoded = serde_json::to_vec(argv).unwrap_or_default();
        Ok(Self {
            args: argv.to_vec(),
            sha256: Sha256::digest(&encoded).into(),
        })
    }

    /// SHA-256 of the command exactly as sent (its JSON array form).
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    /// The arguments.
    #[must_use]
    pub fn args(&self) -> &[String] {
        &self.args
    }
}

/// The command line with the known secret shapes removed.
#[must_use]
pub fn redact_patterns(cmd: &Command) -> String {
    join(&patterns(&cmd.args))
}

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

/// The command line with the known secret shapes, and every value in `values` and its encodings,
/// removed.
#[must_use]
pub fn redact_full(cmd: &Command, values: &[&str]) -> String {
    let mut args = cmd.args.clone();
    for v in values {
        if v.is_empty() {
            continue;
        }
        if v.chars().count() < MIN_MATCH_LEN {
            return MARK.to_owned();
        }
        for form in encodings(v) {
            for a in &mut args {
                if a.contains(form.as_str()) {
                    *a = a.replace(form.as_str(), MARK);
                }
            }
        }
    }
    join(&patterns(&args))
}

/// The forms a value may take on a command line.
fn encodings(v: &str) -> Vec<String> {
    let b = v.as_bytes();
    let mut out = vec![
        v.to_owned(),
        STANDARD.encode(b),
        STANDARD_NO_PAD.encode(b),
        URL_SAFE.encode(b),
        URL_SAFE_NO_PAD.encode(b),
        hex(b, false),
        hex(b, true),
        percent(v, false),
        percent(v, true),
    ];
    // Longest first, so a form that contains another is replaced whole.
    out.sort_by_key(|s| std::cmp::Reverse(s.len()));
    out.dedup();
    out.retain(|s| !s.is_empty());
    out
}

fn hex(b: &[u8], upper: bool) -> String {
    let digits: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(char::from(digits[usize::from(x >> 4)]));
        s.push(char::from(digits[usize::from(x & 0xf)]));
    }
    s
}

/// Percent-encoding of everything but unreserved characters; `plus` writes spaces as `+`.
fn percent(v: &str, plus: bool) -> String {
    let mut s = String::with_capacity(v.len() * 3);
    for &x in v.as_bytes() {
        if x.is_ascii_alphanumeric() || matches!(x, b'-' | b'_' | b'.' | b'~') {
            s.push(char::from(x));
        } else if plus && x == b' ' {
            s.push('+');
        } else {
            s.push_str(&format!("%{x:02X}"));
        }
    }
    s
}

fn is_secret_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    SECRET_WORDS.iter().any(|w| n.contains(w))
}

fn patterns(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for a in args {
        if redact_next {
            out.push(MARK.to_owned());
            redact_next = false;
            continue;
        }
        let (arg, next) = flag(a);
        redact_next = next;
        out.push(inline(&arg));
    }
    out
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

/// Joins arguments with single spaces, quoting any that need it, so the line reads as one.
fn join(args: &[String]) -> String {
    let mut s = String::new();
    for (i, a) in args.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&quote(a));
    }
    s
}

/// Single-quotes an argument that is empty or holds whitespace or quotes.
fn quote(a: &str) -> String {
    if !a.is_empty()
        && !a
            .chars()
            .any(|c| c.is_whitespace() || c == '\'' || c == '"' || c == '\\')
    {
        return a.to_owned();
    }
    format!("'{}'", a.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn cmd(args: &[&str]) -> Command {
        Command::new(&args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn known_shapes() {
        let cases: &[(&[&str], &str)] = &[
            (
                &["mysql", "-uroot", "-phunter2", "db"],
                "mysql -uroot -p[redacted] db",
            ),
            (
                &["sshpass", "-p", "hunter2", "ssh", "h"],
                "sshpass -p [redacted] ssh h",
            ),
            (
                &["curl", "-H", "Authorization: Bearer abc.def", "https://x/y"],
                "curl -H 'Authorization: [redacted]' https://x/y",
            ),
            (
                &["curl", "-H", "X-Custom-Token: abc", "u"],
                "curl -H 'X-Custom-Token: [redacted]' u",
            ),
            (
                &["tool", "--password=hunter2", "--name=web"],
                "tool --password=[redacted] --name=web",
            ),
            (
                &["tool", "--api-key", "abc123", "--verbose"],
                "tool --api-key [redacted] --verbose",
            ),
            (
                &["curl", "https://h/api?user=a&access_token=xyz&x=1"],
                "curl https://h/api?user=a&access_token=[redacted]&x=1",
            ),
            (
                &["env", "DB_PASSWORD=hunter2", "run"],
                "env DB_PASSWORD=[redacted] run",
            ),
            (
                &["git", "clone", "https://bot:ghp_abc@forge.example/repo.git"],
                "git clone https://bot:[redacted]@forge.example/repo.git",
            ),
            (&["echo", "token abcdef"], "echo 'token [redacted]'"),
            (&["ls", "-la", "/tmp"], "ls -la /tmp"),
            (&["find", ".", "-print"], "find . -print"),
        ];
        for (argv, want) in cases {
            assert_eq!(redact_patterns(&cmd(argv)), *want, "{argv:?}");
        }
    }

    #[test]
    fn removes_the_value_and_its_encodings() {
        let v = "s3cr3t-marker/v+1";
        let forms = encodings(v);
        for form in &forms {
            let c = cmd(&["send", &format!("--data=x{form}y"), form]);
            let out = redact_full(&c, &[v]);
            assert!(!out.contains(form.as_str()), "{form}: {out}");
            assert!(!out.contains(v), "{out}");
        }
        // The pattern pass alone does not know the value.
        let c = cmd(&["send", v]);
        assert_eq!(redact_patterns(&c), format!("send {v}"));
        assert_eq!(redact_full(&c, &[v]), "send [redacted]");
    }

    #[test]
    fn short_values_drop_the_whole_line() {
        let c = cmd(&["run", "abc", "thing"]);
        assert_eq!(redact_full(&c, &["abc"]), MARK);
    }

    #[test]
    fn hash_is_of_the_exact_command() {
        assert_eq!(cmd(&["a", "b c"]).sha256(), cmd(&["a", "b c"]).sha256());
        assert_ne!(cmd(&["a", "b c"]).sha256(), cmd(&["a b", "c"]).sha256());
    }

    #[test]
    fn refuses_bad_text_and_names_the_argument() {
        let argv = vec!["ok".to_owned(), "bad\u{202E}arg".to_owned()];
        match Command::new(&argv) {
            Err(LendError::InvalidText { argv_index, .. }) => assert_eq!(argv_index, Some(1)),
            other => panic!("{other:?}"),
        }
        assert!(Command::new(&[]).is_err());
        assert!(Command::new(&["x".repeat(2001)]).is_err());
    }

    #[test]
    fn quoting_keeps_arguments_apart() {
        assert_eq!(
            redact_patterns(&cmd(&["sh", "-c", "echo it's"])),
            r"sh -c 'echo it'\''s'"
        );
    }
}
