//! Passwords that a shell's command line gives to a program as its input: `echo x | sudo -S ls`.

use super::{MARK, QUOTES};

/// Programs that read a password, or users with passwords, from their input.
const READERS: &[&str] = &[
    "chpasswd",
    "chgpasswd",
    "passwd",
    "smbpasswd",
    "su",
    "kinit",
    "cryptsetup",
];

/// Flags that make a program read one from there.
const FLAGS: &[&str] = &[
    "--password-stdin",
    "--with-token",
    "--passphrase-fd",
    "--passphrase-fd=0",
    "--stdin",
];

/// How many uses of `echo` before a pipe are tried.
const TRIES: usize = 8;

/// What ends a command or begins another.
const BREAKS: [char; 7] = ['|', ';', '&', '(', ')', '`', '\n'];

/// The text with what such programs are given replaced.
pub(super) fn secrets(a: &str) -> String {
    let a = &files(a);
    let mut out = String::with_capacity(a.len());
    let mut copied = 0;
    // How far an `echo` was looked for.
    let mut done = 0;
    let mut line = 0;
    while line < a.len() {
        let mut end = a[line..].find('\n').map_or(a.len(), |i| line + i);
        // The line goes on in the next one.
        while end < a.len() && a[line..end].trim_end().ends_with(['|', '\\']) {
            end = a[end + 1..].find('\n').map_or(a.len(), |i| end + 1 + i);
        }
        let hide = in_line(a, line, end, &mut done);
        let mut next = end + 1;
        for (from, to) in hide {
            out.push_str(&a[copied..from]);
            out.push_str(MARK);
            copied = to;
            done = done.max(to);
            next = next.max(to);
        }
        // Behind a text that went over more than one line, the rest of its last one is looked at too.
        line = next;
    }
    out.push_str(&a[copied..]);
    out
}

/// The text without what `echo` writes into a file that such a program reads: `echo sam:x > f; chpasswd < f`.
fn files(a: &str) -> String {
    let mut names: Vec<&str> = Vec::new();
    let mut before = "";
    for part in a.split_inclusive(BREAKS) {
        if is_reader(part) {
            names.extend(read_from(part));
            let mut left = before.split_whitespace();
            if before.ends_with('|') && left.next() == Some("cat") {
                names.extend(left.map(bare).filter(|w| !w.is_empty()));
            }
        }
        before = part;
    }
    let mut out = String::with_capacity(a.len());
    let (mut copied, mut at) = (0, 0);
    if names.is_empty() {
        return a.to_owned();
    }
    names.sort_unstable();
    names.dedup();
    while let Some(i) = first_echo(&a[at..]).map(|i| at + i) {
        let (goes, end) = command(&a[i..]);
        let mut to = a[i + goes..i + end].split(|c: char| c.is_whitespace() || "<>|".contains(c));
        if to.any(|w| names.binary_search(&bare(w)).is_ok()) {
            let past = i + a[i..i + goes].trim_end().len();
            out.push_str(&a[copied..i]);
            out.push_str(MARK);
            copied = past;
        }
        // One in the text of another is not looked at.
        at = i + end;
    }
    out.push_str(&a[copied..]);
    out
}

/// A word without the quotes around it.
fn bare(w: &str) -> &str {
    w.trim_matches(|c: char| QUOTES.contains(&c) || BREAKS.contains(&c))
}

/// The files that a part of a line takes its input from.
fn read_from(part: &str) -> impl Iterator<Item = &str> {
    part.match_indices('<').filter_map(move |(i, _)| {
        let after = &part[i + 1..];
        let alone = !part[..i].ends_with('<') && !after.starts_with(['<', '(', '&']);
        let name = bare(after.split_whitespace().next()?);
        (alone && !name.is_empty()).then_some(name)
    })
}

/// Where the arguments of a command end that begin this text, and where all of it does, with what its output goes to.
fn command(text: &str) -> (usize, usize) {
    let mut goes = None;
    let mut quote = None;
    let mut escaped = false;
    for (i, c) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match (quote, c) {
            (None | Some('"'), '\\') => escaped = true,
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), _) if q == c => quote = None,
            (Some(_), _) => {}
            (None, '>' | '|') => {
                goes.get_or_insert(i);
            }
            (None, ';' | '&' | '\n' | ')') => return (goes.unwrap_or(i), i),
            _ => {}
        }
    }
    (goes.unwrap_or(text.len()), text.len())
}

/// What to hide because of one line. `done` is what was dealt with before.
fn in_line(a: &str, from: usize, end: usize, done: &mut usize) -> Vec<(usize, usize)> {
    let mut hide = Vec::new();
    if from >= end {
        return hide;
    }
    let line = &a[from..end];
    let before = *done;
    let mut reads = false;
    let mut at = 0;
    for part in line.split_inclusive(['|', ';', '&', '(', ')', '`']) {
        if is_reader(part) {
            reads = true;
            let left = line[..at].trim_end_matches('&');
            if let Some(b) = left.strip_suffix('|').filter(|b| !b.ends_with('|')) {
                let pipe = from + b.len();
                if pipe > *done {
                    if let Some((f, t)) = echoed(&a[*done..pipe]) {
                        hide.push((*done + f, *done + t));
                    }
                    *done = pipe;
                }
            }
        }
        at += part.len();
    }
    if !reads {
        return hide;
    }
    // `sudo -S ls < <(echo x)`
    let mut at = from;
    while let Some(i) = a[at..end].find("<(").map(|i| at + i + 2) {
        let inside = &a[i..end];
        let to = closes(inside);
        if let Some(f) = first_echo(&inside[..to]) {
            hide.push((i + f, i + to));
        }
        at = i + to;
    }
    let mut at = from;
    while let Some(i) = a[at..end].find("<<").map(|i| at + i) {
        let past = i + a[i..end].len() - a[i..end].trim_start_matches('<').len();
        at = past;
        if past - i == 3 {
            let value = past + a[past..].len() - a[past..].trim_start_matches([' ', '\t']).len();
            let to = value + word_length(&a[value..]);
            if to > value {
                hide.push((value, to));
            }
            if to >= end {
                break;
            }
            at = to;
        } else if past - i == 2 {
            let name = a[past..end].trim_start_matches(['-', ' ']);
            let name = name.trim_start_matches(['\'', '"', '\\']);
            let stop = |c: char| c.is_whitespace() || "'\"\\|;&)<>".contains(c);
            let name = &name[..name.find(stop).unwrap_or(name.len())];
            let body = (end + 1).min(a.len());
            let mut to = body;
            for l in a[body..].split_inclusive('\n') {
                if l.trim().trim_matches(QUOTES) == name {
                    break;
                }
                to += l.len();
            }
            // The line's end before the closing name stays.
            let to = if to > body && a[..to].ends_with('\n') {
                to - 1
            } else {
                to
            };
            if to > body {
                hide.push((body, to));
            }
            break;
        }
    }
    hide.sort_unstable();
    let mut last = before;
    hide.retain(|h| {
        let apart = h.0 >= last;
        last = last.max(h.1);
        apart
    });
    hide
}

/// Whether the program in this part of a line reads a password from its input. A part in quotes can be a command line of
/// its own, as in `ssh h 'sudo -S ls'`.
fn is_reader(part: &str) -> bool {
    #[derive(PartialEq)]
    enum At {
        Program,
        Sudo,
        SudoValue,
        Vault,
        Htpasswd,
        Rest,
    }
    let mut at = At::Program;
    for w in part.split_whitespace() {
        if w.starts_with(QUOTES) {
            at = At::Program;
        }
        let w = w
            .trim_matches(QUOTES)
            .trim_end_matches([';', '|', '&', ')', '`', '(']);
        let w = w.trim_matches(QUOTES);
        if FLAGS.contains(&w) {
            return true;
        }
        let short = |c| w.starts_with('-') && !w.starts_with("--") && w.contains(c);
        at = match at {
            At::Sudo if short('S') => return true,
            At::Sudo if matches!(w, "-u" | "-g" | "-h" | "-p" | "-U" | "-C") => At::SudoValue,
            At::Sudo if w.starts_with('-') => At::Sudo,
            At::SudoValue => At::Sudo,
            At::Program | At::Sudo => match w.rsplit('/').next().unwrap_or(w) {
                p if READERS.contains(&p) => return true,
                "" | "\\" | "sudo" | "doas" | "env" | "exec" => At::Sudo,
                "vault" | "bao" => At::Vault,
                "htpasswd" => At::Htpasswd,
                _ if w.contains('=') => At::Program,
                _ => At::Rest,
            },
            // As in `ssh h sudo -S ls`.
            At::Rest if w == "sudo" => At::Sudo,
            At::Vault if w == "login" => return true,
            At::Htpasswd if short('i') => return true,
            at => at,
        };
    }
    false
}

/// What an `echo` or `printf` in this text writes to the pipe at its end.
fn echoed(text: &str) -> Option<(usize, usize)> {
    let end = text.trim_end().len();
    let mut last = None;
    let mut to = end;
    for _ in 0..TRIES {
        let Some((start, word)) = last_echo(&text[..to]) else {
            break;
        };
        to = word;
        match leads(&text[start..end]) {
            Leads::There => return Some((start, end)),
            // In a word of what is written, as in `echo "an echo of it"`.
            Leads::InQuotes => last = Some((start, end)),
            Leads::Elsewhere => return last,
            Leads::OutOfGroup => {
                // `(echo x; echo x) | passwd`: all of them.
                let first = text[..start].rfind(['(', '{']).map_or(0, |i| i + 1);
                let from = first_echo(&text[first..start]).map_or(start, |i| first + i);
                return Some((from, end));
            }
        }
    }
    last
}

/// Where the last `echo` or `printf` begins, and where what it writes does.
fn last_echo(text: &str) -> Option<(usize, usize)> {
    let mut to = text.len();
    loop {
        let (i, n) = ["echo", "printf"]
            .iter()
            .filter_map(|p| text[..to].rfind(p).map(|i| (i, p.len())))
            .max()?;
        if let Some(start) = starts(text, i, n) {
            return Some((start, i));
        }
        to = i;
    }
}

fn first_echo(text: &str) -> Option<usize> {
    let mut at = 0;
    loop {
        let (i, n) = ["echo", "printf"]
            .iter()
            .filter_map(|p| text[at..].find(p).map(|i| (at + i, p.len())))
            .min()?;
        if let Some(start) = starts(text, i, n) {
            return Some(start);
        }
        at = i + n;
    }
}

/// Where the arguments begin, if this is a word of its own.
fn starts(text: &str, i: usize, n: usize) -> Option<usize> {
    let alone = text[..i]
        .chars()
        .next_back()
        .is_none_or(|c| c.is_whitespace() || "(){|;&`'\"/".contains(c));
    let after = &text[i + n..];
    let args = after.trim_start();
    (alone && (args.len() < after.len() || after.is_empty())).then(|| text.len() - args.len())
}

/// Where the bracket closes that was open before this text.
fn closes(text: &str) -> usize {
    let mut quote = None;
    let mut open = 0_u32;
    let mut escaped = false;
    for (i, c) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match (quote, c) {
            (None | Some('"'), '\\') => escaped = true,
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), _) if q == c => quote = None,
            (None, '(') => open += 1,
            (None, ')') if open == 0 => return i,
            (None, ')') => open -= 1,
            _ => {}
        }
    }
    text.len()
}

enum Leads {
    There,
    InQuotes,
    /// Another command comes in between.
    Elsewhere,
    /// It is in brackets that end before the pipe.
    OutOfGroup,
}

fn leads(text: &str) -> Leads {
    let mut quote = None;
    let mut open = 0_u32;
    let mut escaped = false;
    let mut elsewhere = false;
    for c in text.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match (quote, c) {
            (None | Some('"'), '\\') => escaped = true,
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), _) if q == c => quote = None,
            (Some(_), _) => {}
            (None, '(' | '{') => open += 1,
            (None, ')' | '}') if open == 0 => return Leads::OutOfGroup,
            (None, ')' | '}') => open -= 1,
            (None, ';' | '&' | '\n') if open == 0 => elsewhere = true,
            _ => {}
        }
    }
    match (quote, elsewhere) {
        (Some(_), _) => Leads::InQuotes,
        (None, true) => Leads::Elsewhere,
        (None, false) => Leads::There,
    }
}

/// How long a word of the shell is, with the quotes in it.
fn word_length(text: &str) -> usize {
    let mut quote = None;
    let mut escaped = false;
    for (i, c) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match (quote, c) {
            (None | Some('"'), '\\') => escaped = true,
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), _) if q == c => quote = None,
            (None, _) if c.is_whitespace() || ";|&)".contains(c) => return i,
            _ => {}
        }
    }
    text.len()
}
