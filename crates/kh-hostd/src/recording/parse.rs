//! From the kernel's audit records to what an account ran.
//!
//! One event is several records with the same number, and events can be mixed with each other. Much of the text in
//! them was chosen by the account that is being recorded, so everything here has a limit.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The key of the rules for programs.
pub const KEY_COMMAND: &str = "kh-cmd";
/// The key of the rules for `io_uring`.
pub const KEY_RING: &str = "kh-ring";

const SYSCALL: u16 = 1300;
/// A change of the audit rules or settings.
pub const CONFIG_CHANGE: u16 = 1305;
const CWD: u16 = 1307;
const EXECVE: u16 = 1309;
const END: u16 = 1320;
/// Stands in for the system call when `io_uring` made it.
const RING: u16 = 1336;

/// The most bytes of arguments kept for one program.
const MAX_ARGS_BYTES: usize = 64 * 1024;
/// The most arguments kept for one program.
const MAX_ARGS: usize = 4096;
/// The most bytes kept of a path.
const MAX_PATH_BYTES: usize = 4096;
/// How many events may be unfinished at once.
const MAX_OPEN: usize = 256;

/// One thing that was recorded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// The kernel's number for it. It starts again at each boot.
    pub serial: u64,
    /// When, in Unix milliseconds.
    pub at: u64,
    /// Which of the helper's rules it matched.
    pub key: String,
    /// The process.
    pub pid: u32,
    /// Its parent.
    pub ppid: u32,
    /// The account that logged in, or `u32::MAX`.
    pub auid: u32,
    /// The account it runs as.
    pub uid: u32,
    /// The account whose rights it uses.
    pub euid: u32,
    /// The program's file.
    pub exe: String,
    /// The folder it was started in.
    pub cwd: String,
    /// Its arguments, with its own name first.
    pub args: Vec<String>,
    /// Whether something was too long to keep whole.
    pub cut: bool,
}

/// The records of one event so far.
#[derive(Debug, Default)]
struct Open {
    event: Event,
    args: BTreeMap<usize, Vec<u8>>,
    bytes: usize,
}

/// Puts records together into events.
#[derive(Debug, Default)]
pub struct Assembler {
    open: BTreeMap<u64, Open>,
}

/// `audit(1797951054.917:15): ` in front of each record: the time in milliseconds, the number, and the rest.
fn head(text: &[u8]) -> Option<(u64, u64, &[u8])> {
    let rest = text.strip_prefix(b"audit(")?;
    let end = rest.iter().take(64).position(|b| *b == b')')?;
    let stamp = std::str::from_utf8(rest.get(..end)?).ok()?;
    let (time, serial) = stamp.split_once(':')?;
    let (secs, ms) = time.split_once('.')?;
    if ms.len() != 3 {
        return None;
    }
    let at = secs
        .parse::<u64>()
        .ok()?
        .checked_mul(1000)?
        .checked_add(ms.parse().ok()?)?;
    let body = rest.get(end + 1..)?;
    Some((
        at,
        serial.parse().ok()?,
        body.strip_prefix(b":").unwrap_or(body),
    ))
}

/// The `name=value` pairs. The kernel writes a value with a space, a quote or a control character in hex, so a space
/// always ends one.
fn pairs(body: &[u8]) -> impl Iterator<Item = (&str, &[u8])> {
    body.split(|b| matches!(b, b' ' | b'\n' | 0))
        .filter_map(|w| {
            let at = w.iter().position(|b| *b == b'=')?;
            let (name, value) = w.split_at(at);
            Some((std::str::from_utf8(name).ok()?, value.get(1..)?))
        })
}

fn nibble(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// Text as the kernel writes it: in quotes, or in hex.
fn text(value: &[u8]) -> Option<Vec<u8>> {
    if let Some(v) = value.strip_prefix(b"\"") {
        return Some(v.strip_suffix(b"\"")?.to_vec());
    }
    if !value.len().is_multiple_of(2) {
        return None;
    }
    value
        .chunks_exact(2)
        .map(|p| Some(nibble(p[0])? << 4 | nibble(p[1])?))
        .collect()
}

fn path(value: &[u8], cut: &mut bool) -> String {
    let Some(mut t) = text(value) else {
        return String::new();
    };
    if t.len() > MAX_PATH_BYTES {
        t.truncate(MAX_PATH_BYTES);
        *cut = true;
    }
    String::from_utf8_lossy(&t).into_owned()
}

/// `a3`, or `a3[1]` for a piece of a long one.
fn argument(name: &str) -> Option<usize> {
    let n = name.strip_prefix('a')?;
    n.split_once('[').map_or(n, |(n, _)| n).parse().ok()
}

impl Open {
    fn syscall(&mut self, body: &[u8]) {
        let e = &mut self.event;
        for (name, v) in pairs(body) {
            let number = || std::str::from_utf8(v).ok()?.parse().ok();
            match name {
                "pid" => e.pid = number().unwrap_or(0),
                "ppid" => e.ppid = number().unwrap_or(0),
                "auid" => e.auid = number().unwrap_or(u32::MAX),
                "uid" => e.uid = number().unwrap_or(u32::MAX),
                "euid" => e.euid = number().unwrap_or(u32::MAX),
                "exe" => e.exe = path(v, &mut e.cut),
                "key" => e.key = path(v, &mut e.cut),
                _ => {}
            }
        }
    }

    fn arguments(&mut self, body: &[u8]) {
        for (name, v) in pairs(body) {
            let Some(n) = argument(name) else { continue };
            let Some(piece) = text(v) else {
                self.event.cut = true;
                continue;
            };
            let room = MAX_ARGS_BYTES.saturating_sub(self.bytes);
            if n >= MAX_ARGS || piece.len() > room {
                self.event.cut = true;
            }
            if n < MAX_ARGS {
                let keep = &piece[..piece.len().min(room)];
                self.bytes += keep.len();
                self.args.entry(n).or_default().extend(keep);
            }
        }
    }

    fn done(mut self) -> Event {
        self.event.args = self
            .args
            .into_values()
            .map(|a| String::from_utf8_lossy(&a).into_owned())
            .collect();
        self.event
    }
}

impl Assembler {
    /// Takes one record, and returns an event that is now whole. Events of other rules are left out.
    pub fn take(&mut self, kind: u16, record: &[u8]) -> Option<Event> {
        if !matches!(kind, SYSCALL | RING | CWD | EXECVE | END) {
            return None;
        }
        let (at, serial, body) = head(record)?;
        if matches!(kind, SYSCALL | RING) {
            let mut o = Open::default();
            o.event.serial = serial;
            o.event.at = at;
            o.syscall(body);
            if ![KEY_COMMAND, KEY_RING].contains(&o.event.key.as_str()) {
                return None;
            }
            self.open.insert(serial, o);
            if self.open.len() > MAX_OPEN {
                // Its end was lost. What there is of it still counts.
                let (_, mut old) = self.open.pop_first()?;
                old.event.cut = true;
                return Some(old.done());
            }
            return None;
        }
        if kind == END {
            return self.open.remove(&serial).map(Open::done);
        }
        let o = self.open.get_mut(&serial)?;
        if kind == EXECVE {
            o.arguments(body);
        } else if let Some((_, v)) = pairs(body).find(|(n, _)| *n == "cwd") {
            o.event.cwd = path(v, &mut o.event.cut);
        }
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const CALL: &str = "arch=c000003e syscall=59 success=yes exit=0 a0=7f9b a1=7f9c items=2 ppid=11 pid=12 \
        auid=4294967295 uid=1001 gid=1001 euid=1002 tty=(none) ses=1 comm=\"echo\" exe=\"/usr/bin/echo\" key=\"kh-cmd\"";

    fn put(a: &mut Assembler, kind: u16, n: u64, body: &str) -> Option<Event> {
        a.take(
            kind,
            format!("audit(1797951054.917:{n}): {body}").as_bytes(),
        )
    }

    #[test]
    fn mixed_records_become_whole_events() {
        let mut a = Assembler::default();
        assert_eq!(put(&mut a, SYSCALL, 5, CALL), None);
        assert_eq!(put(&mut a, SYSCALL, 6, CALL), None);
        put(&mut a, EXECVE, 6, "argc=1 a0=\"other\"");
        put(
            &mut a,
            EXECVE,
            5,
            "argc=3 a0=\"echo\" a1=6120620A22 a2=\"pid=1\"",
        );
        put(&mut a, CWD, 5, "cwd=\"/home/ai\"");
        let e = put(&mut a, END, 5, "").unwrap();
        assert_eq!(e.args, ["echo", "a b\n\"", "pid=1"]);
        assert_eq!((e.at, e.serial), (1_797_951_054_917, 5));
        assert_eq!((e.pid, e.ppid, e.uid, e.euid), (12, 11, 1001, 1002));
        assert_eq!((e.auid, e.cut), (u32::MAX, false));
        assert_eq!(
            (e.exe.as_str(), e.cwd.as_str()),
            ("/usr/bin/echo", "/home/ai")
        );
        assert_eq!(put(&mut a, END, 6, "").unwrap().args, ["other"]);
        assert!(a.open.is_empty());
    }

    #[test]
    fn long_arguments_come_in_pieces() {
        let mut a = Assembler::default();
        put(&mut a, SYSCALL, 1, CALL);
        put(&mut a, EXECVE, 1, "argc=2 a0=\"x\" a1_len=6 a1[0]=\"abc\"");
        put(&mut a, EXECVE, 1, "a1[1]=\"def\"");
        let e = put(&mut a, END, 1, "").unwrap();
        assert_eq!((e.args, e.cut), (vec!["x".into(), "abcdef".into()], false));

        put(&mut a, SYSCALL, 2, CALL);
        for n in 0..200 {
            put(&mut a, EXECVE, 2, &format!("a{n}=\"{}\"", "y".repeat(1000)));
        }
        put(&mut a, EXECVE, 2, "a99999999=\"z\"");
        let e = put(&mut a, END, 2, "").unwrap();
        assert!(e.cut);
        assert_eq!(
            e.args.iter().map(String::len).sum::<usize>(),
            MAX_ARGS_BYTES
        );
    }

    #[test]
    fn other_events_and_broken_records_are_left_out() {
        let mut a = Assembler::default();
        put(&mut a, SYSCALL, 1, &CALL.replace("kh-cmd", "other"));
        assert_eq!(put(&mut a, END, 1, ""), None);
        for r in [
            "",
            "audit(",
            "audit(1.2:3): x",
            "audit(9999999999999999999.000:1): x",
            "audit(1.000:x):",
        ] {
            assert_eq!(a.take(SYSCALL, r.as_bytes()), None);
        }
        // Ends that never come don't fill the memory.
        let mut early = 0;
        for n in 0..1000 {
            early += usize::from(put(&mut a, SYSCALL, n, CALL).is_some_and(|e| e.cut));
        }
        assert_eq!((early, a.open.len()), (1000 - MAX_OPEN, MAX_OPEN));
    }
}
