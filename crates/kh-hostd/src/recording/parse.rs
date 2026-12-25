//! From the kernel's audit records to what an account ran.
//!
//! One event is several records with the same number, and events can be mixed with each other. Much of the text in
//! them was chosen by the account that is being recorded, so everything here has a limit.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The key of the rules for programs.
pub const KEY_COMMAND: &str = "kh-cmd";
/// How the key of the rules for a lent folder begins. The loan's id follows.
pub const KEY_FILE: &str = "kh-file:";
/// How the key of the rule for a delivered value begins. The delivery's id follows.
pub const KEY_READ: &str = "kh-read:";
/// The key of the rules for tries to open a file that were refused.
pub const KEY_TRY: &str = "kh-try";
/// The key of the rules for `io_uring`.
pub const KEY_RING: &str = "kh-ring";

const SYSCALL: u16 = 1300;
/// A change of the audit rules or settings.
pub const CONFIG_CHANGE: u16 = 1305;
const PATH: u16 = 1302;
const CWD: u16 = 1307;
const EXECVE: u16 = 1309;
const END: u16 = 1320;
/// Stands in for the system call when `io_uring` made it.
const RING: u16 = 1336;
/// The flags of an `openat2`, which are in memory and so not among the arguments.
const OPENAT2: u16 = 1337;

/// The most bytes of arguments kept for one program.
const MAX_ARGS_BYTES: usize = 64 * 1024;
/// The most arguments kept for one program.
const MAX_ARGS: usize = 4096;
/// The most bytes kept of a path.
const MAX_PATH_BYTES: usize = 4096;
/// The most files kept for one system call. The kernel's own calls name five at most.
const MAX_ITEMS: usize = 16;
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
    /// What a system call did with the files below. Only for lent folders, and never written down like this.
    #[serde(skip)]
    pub use_: Use,
    /// The files.
    #[serde(skip)]
    pub items: Vec<Item>,
    /// The process's handle of the folder that the name of a refused try begins at, if it isn't `cwd`.
    #[serde(skip)]
    pub from: Option<i32>,
}

/// What a system call does with a file that it neither makes nor removes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Use {
    /// Opens it for reading.
    Read,
    /// Opens it for writing, or changes its length.
    Write,
    /// Reads its attributes, or where a link leads.
    Glance,
    /// Changes its owner, mode or attributes, or anything else that isn't known here.
    #[default]
    Rights,
}

/// What a system call did with a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// It was there and stays.
    Normal,
    /// It was made.
    Created,
    /// It was removed.
    Deleted,
    /// The folder that a made or removed name is in.
    Parent,
}

/// One file that a system call named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Its name as the program gave it, or as much of it as the kernel says.
    pub name: Vec<u8>,
    /// Its number in its file system. 0 if the kernel didn't get as far as the file.
    pub inode: u64,
    /// The file system, as major and minor number.
    pub dev: (u32, u32),
    /// Whether it is a folder.
    pub folder: bool,
    /// What was done with the name.
    pub role: Role,
}

/// Numbers of the system calls that matter here, by architecture.
struct Numbers {
    arch: u32,
    /// `open`, whose flags are the second argument.
    open: Option<u32>,
    /// `openat`, whose flags are the third.
    openat: u32,
    /// `creat`, `truncate`, `ftruncate`, their 64-bit forms, and `fallocate`.
    write: &'static [u32],
    /// `readlink`, `readlinkat`, and reading or listing attributes.
    glance: &'static [u32],
}

const NUMBERS: &[Numbers] = &[
    Numbers {
        arch: 0xC000_003E,
        open: Some(2),
        openat: 257,
        write: &[85, 76, 77, 285],
        glance: &[89, 267, 191, 192, 193, 194, 195, 196],
    },
    Numbers {
        arch: 0x4000_0003,
        open: Some(5),
        openat: 295,
        write: &[8, 92, 93, 193, 194, 324],
        glance: &[85, 305, 229, 230, 231, 232, 233, 234],
    },
    Numbers {
        arch: 0xC000_00B7,
        open: None,
        openat: 56,
        write: &[45, 46, 47],
        glance: &[78, 8, 9, 10, 11, 12, 13],
    },
    Numbers {
        arch: 0x4000_0028,
        open: Some(5),
        openat: 322,
        write: &[8, 92, 93, 193, 194, 352],
        glance: &[85, 332, 229, 230, 231, 232, 233, 234],
    },
];
/// The same on every architecture: `openat2`, `getxattrat` and `listxattrat`.
const ANY_OPENAT2: u32 = 437;
const ANY_GLANCE: &[u32] = &[464, 465];

/// What opening with these flags is for.
const fn opened(flags: u64) -> Use {
    const ACCESS: u64 = 0o3;
    const TRUNCATE: u64 = 0o1000;
    if flags & ACCESS == 0 && flags & TRUNCATE == 0 {
        Use::Read
    } else {
        Use::Write
    }
}

fn use_of(arch: u32, call: u32, a1: u64, a2: u64) -> Use {
    if ANY_GLANCE.contains(&call) {
        return Use::Glance;
    }
    let Some(n) = NUMBERS.iter().find(|n| n.arch == arch) else {
        return Use::Rights;
    };
    if n.open == Some(call) {
        opened(a1)
    } else if n.openat == call {
        opened(a2)
    } else if n.write.contains(&call) || call == ANY_OPENAT2 {
        // The flags of `openat2` come in a record of their own.
        Use::Write
    } else if n.glance.contains(&call) {
        Use::Glance
    } else {
        Use::Rights
    }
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

fn path_bytes(value: &[u8], cut: &mut bool) -> Vec<u8> {
    let mut t = text(value).unwrap_or_default();
    if t.len() > MAX_PATH_BYTES {
        t.truncate(MAX_PATH_BYTES);
        *cut = true;
    }
    t
}

fn path(value: &[u8], cut: &mut bool) -> String {
    String::from_utf8_lossy(&path_bytes(value, cut)).into_owned()
}

/// `a3`, or `a3[1]` for a piece of a long one.
fn argument(name: &str) -> Option<usize> {
    let n = name.strip_prefix('a')?;
    n.split_once('[').map_or(n, |(n, _)| n).parse().ok()
}

impl Open {
    fn syscall(&mut self, body: &[u8]) {
        let e = &mut self.event;
        let hex = |v: &[u8]| u64::from_str_radix(std::str::from_utf8(v).ok()?, 16).ok();
        let (mut arch, mut call, mut a0, mut a1, mut a2) = (0, 0, 0, 0, 0);
        for (name, v) in pairs(body) {
            let number = || std::str::from_utf8(v).ok()?.parse().ok();
            match name {
                "arch" => arch = hex(v).and_then(|n| u32::try_from(n).ok()).unwrap_or(0),
                "syscall" => call = number().unwrap_or(0),
                "a0" => a0 = hex(v).unwrap_or(0),
                "a1" => a1 = hex(v).unwrap_or(0),
                "a2" => a2 = hex(v).unwrap_or(0),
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
        e.use_ = use_of(arch, call, a1, a2);
        let at = call == ANY_OPENAT2 || NUMBERS.iter().any(|n| (n.arch, n.openat) == (arch, call));
        if at && e.key == KEY_TRY {
            // A handle is 32 bits, whatever else the register holds. The number below stands for `cwd`.
            const HERE: i32 = -100;
            let low = u32::try_from(a0 & u64::from(u32::MAX)).unwrap_or(0);
            e.from = Some(low.cast_signed()).filter(|n| *n != HERE);
        }
    }

    fn item(&mut self, body: &[u8]) {
        let e = &mut self.event;
        if !e.key.starts_with(KEY_FILE) && e.key != KEY_TRY {
            return;
        }
        let mut i = Item {
            name: Vec::new(),
            inode: 0,
            dev: (0, 0),
            folder: false,
            role: Role::Normal,
        };
        for (name, v) in pairs(body) {
            let word = std::str::from_utf8(v).unwrap_or_default();
            match name {
                "name" => i.name = path_bytes(v, &mut e.cut),
                "inode" => i.inode = word.parse().unwrap_or(0),
                "dev" => {
                    let part = |t| u32::from_str_radix(t, 16).unwrap_or(0);
                    i.dev = word
                        .split_once(':')
                        .map_or((0, 0), |(a, b)| (part(a), part(b)));
                }
                "mode" => {
                    let mode = u32::from_str_radix(word, 8).unwrap_or(0);
                    i.folder = mode & 0o170_000 == 0o040_000;
                }
                "nametype" => {
                    i.role = match word {
                        "CREATE" => Role::Created,
                        "DELETE" => Role::Deleted,
                        "PARENT" => Role::Parent,
                        _ => Role::Normal,
                    }
                }
                _ => {}
            }
        }
        if e.items.len() < MAX_ITEMS {
            e.items.push(i);
        } else {
            e.cut = true;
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
        if !matches!(kind, SYSCALL | RING | CWD | EXECVE | END | PATH | OPENAT2) {
            return None;
        }
        let (at, serial, body) = head(record)?;
        if matches!(kind, SYSCALL | RING) {
            let mut o = Open::default();
            o.event.serial = serial;
            o.event.at = at;
            o.syscall(body);
            if ![KEY_COMMAND, KEY_RING, KEY_TRY].contains(&o.event.key.as_str())
                && !o.event.key.starts_with(KEY_FILE)
                && !o.event.key.starts_with(KEY_READ)
            {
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
        } else if kind == PATH {
            o.item(body);
        } else if kind == OPENAT2 {
            let flags = pairs(body)
                .find(|(n, _)| *n == "oflag")
                .and_then(|(_, v)| u64::from_str_radix(std::str::from_utf8(v).ok()?, 8).ok());
            o.event.use_ = flags.map_or(Use::Write, opened);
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
    fn what_was_done_with_a_file_is_read() {
        let mut a = Assembler::default();
        let call = |call: &str| {
            CALL.replace("kh-cmd", "kh-file:g_1")
                .replace("syscall=59", call)
                .replace("a1=7f9c", "a1=7f9c a2=80241")
        };
        put(&mut a, SYSCALL, 1, &call("syscall=257"));
        let p =
            "item=0 name=\"/run/x/\" inode=7 dev=fe:00 mode=040755 ouid=0 nametype=PARENT cap_fp=0";
        put(&mut a, PATH, 1, p);
        let p = "item=1 name=612062 inode=8 dev=fe:00 mode=0100644 ouid=0 nametype=CREATE cap_fp=0";
        put(&mut a, PATH, 1, p);
        let p = "item=2 name=(null) inode=9 dev=fe:00 mode=0100644 ouid=0 nametype=NORMAL cap_fp=0";
        put(&mut a, PATH, 1, p);
        let e = put(&mut a, END, 1, "").unwrap();
        assert_eq!(e.use_, Use::Write);
        let got: Vec<_> = e
            .items
            .iter()
            .map(|i| (i.name.as_slice(), i.inode, i.folder, i.role))
            .collect();
        assert_eq!(
            got,
            [
                (b"/run/x/".as_slice(), 7, true, Role::Parent),
                (b"a b".as_slice(), 8, false, Role::Created),
                (b"".as_slice(), 9, false, Role::Normal),
            ]
        );
        for (c, flags, what) in [
            ("syscall=257", None, Use::Write),
            ("syscall=2", None, Use::Read),
            ("syscall=90", None, Use::Rights),
            ("syscall=191", None, Use::Glance),
            ("syscall=437", None, Use::Write),
            (
                "syscall=437",
                Some("oflag=02000000 mode=0 resolve=0x0"),
                Use::Read,
            ),
            (
                "syscall=437",
                Some("oflag=0102 mode=0600 resolve=0x0"),
                Use::Write,
            ),
        ] {
            put(&mut a, SYSCALL, 2, &call(c).replace("a1=7f9c", "a1=0"));
            if let Some(f) = flags {
                put(&mut a, OPENAT2, 2, f);
            }
            assert_eq!(put(&mut a, END, 2, "").unwrap().use_, what, "{c}");
        }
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
