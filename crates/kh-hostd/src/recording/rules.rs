//! The audit rules that the helper puts in the kernel, in the kernel's own form (`struct audit_rule_data`).

use super::parse::{KEY_COMMAND, KEY_FILE, KEY_READ, KEY_RING, KEY_TRY};
use kh_core::id::{DeliveryId, FolderLoanId};

const LIST_EXIT: u32 = 4;
const LIST_EXCLUDE: u32 = 5;
const LIST_RING: u32 = 7;
const LIST_TASK: u32 = 1;
/// Asks for a place in front of the rules that are there.
const PREPEND: u32 = 0x10;
const NEVER: u32 = 0;
const ALWAYS: u32 = 2;

const UID: u32 = 1;
const LOGIN_UID: u32 = 9;
const ARCH: u32 = 11;
const MESSAGE: u32 = 12;
const EXIT: u32 = 103;
const SUCCESS: u32 = 104;
const WATCH: u32 = 105;
const PERM: u32 = 106;
const DIR: u32 = 107;
const KEY: u32 = 210;

const EQUAL: u32 = 0x4000_0000;
const NOT_EQUAL: u32 = 0x3000_0000;
const AT_LEAST: u32 = 0x6000_0000;
const AT_MOST: u32 = 0x5000_0000;

const FIELDS: usize = 64;
/// Three numbers, the mask of system calls, the three lists of fields, and the length of the text.
const FIXED_BYTES: usize = (3 + 64 + 3 * FIELDS + 1) * 4;

/// The kernel's numbers for one way of making system calls: the architecture, `execve` and `execveat`.
type Calls = (u32, u32, u32);

#[cfg(target_arch = "x86_64")]
const CALLS: &[Calls] = &[(0xC000_003E, 59, 322), (0x4000_0003, 11, 358)];
#[cfg(target_arch = "aarch64")]
const CALLS: &[Calls] = &[(0xC000_00B7, 221, 281), (0x4000_0028, 11, 387)];

/// The calls that open a file by name, or change its length: `open`, `openat`, `openat2`, `creat`, `truncate` and
/// `truncate64`, by architecture.
#[cfg(target_arch = "x86_64")]
const OPENS: &[(u32, &[u32])] = &[
    (0xC000_003E, &[2, 257, 437, 85, 76]),
    (0x4000_0003, &[5, 295, 437, 8, 92, 193]),
];
#[cfg(target_arch = "aarch64")]
const OPENS: &[(u32, &[u32])] = &[
    (0xC000_00B7, &[56, 437, 45]),
    (0x4000_0028, &[5, 322, 437, 8, 92, 193]),
];
/// The answers that count as refused: no permission, and a mount that is for reading only.
const REFUSED: [i32; 2] = [-13, -30];

/// The `io_uring` operations that reach files by name: `openat`, `openat2`, `renameat`, `unlinkat`, `mkdirat`,
/// `symlinkat` and `linkat`.
const RING_CALLS: &[u32] = &[18, 28, 35, 36, 37, 38, 39];

/// Every system call, in the form that the kernel lists: the last 16 bits stand for classes of calls, which the kernel
/// writes out.
const EVERY_CALL: [u32; 64] = {
    let mut m = [u32::MAX; 64];
    m[63] = 0xFFFF;
    m
};
/// Writing, reading, and changing rights. Starting a program is left to the rules for programs, since the first rule
/// that matches is the only one that counts.
const USES: u32 = 2 | READING | 8;
const READING: u32 = 4;

/// One rule, as the kernel lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule(Vec<u8>);

impl Rule {
    fn new(list: u32, calls: &[u32], fields: &[(u32, u32, u32)], key: &str) -> Self {
        let mut mask = [0_u32; 64];
        for c in calls {
            mask[(*c / 32) as usize] |= 1 << (c % 32);
        }
        Self::with(list, &mask, None, fields, key)
    }

    fn with(
        list: u32,
        mask: &[u32; 64],
        place: Option<(u32, &str)>,
        fields: &[(u32, u32, u32)],
        key: &str,
    ) -> Self {
        let mut words = vec![0_u32; FIXED_BYTES / 4];
        let len = |t: &str| u32::try_from(t.len()).unwrap_or(0);
        let text = place.map(|(_, p)| p);
        // The texts follow the numbers, in the order of their fields.
        let all: Vec<(u32, u32, u32)> = place
            .map(|(field, p)| (field, EQUAL, len(p)))
            .into_iter()
            .chain(fields.iter().copied())
            .chain([(KEY, EQUAL, len(key))])
            .collect();
        words[0] = list;
        words[1] = ALWAYS;
        words[2] = u32::try_from(all.len()).unwrap_or(0);
        words[3..67].copy_from_slice(mask);
        for (i, (field, op, value)) in all.iter().enumerate() {
            words[67 + i] = *field;
            words[67 + FIELDS + i] = *value;
            words[67 + 2 * FIELDS + i] = *op;
        }
        words[67 + 3 * FIELDS] = text.map_or(0, len) + len(key);
        let mut b: Vec<u8> = words.iter().flat_map(|w| w.to_ne_bytes()).collect();
        b.extend(text.unwrap_or_default().as_bytes());
        b.extend(key.as_bytes());
        Self(b)
    }

    /// Reads one from the kernel's list.
    #[must_use]
    pub fn listed(bytes: &[u8]) -> Option<Self> {
        let r = Self(bytes.get(..FIXED_BYTES)?.to_vec());
        let text = r.word(FIXED_BYTES / 4 - 1) as usize;
        Some(Self(bytes.get(..FIXED_BYTES.checked_add(text)?)?.to_vec()))
    }

    fn word(&self, n: usize) -> u32 {
        self.0
            .get(n * 4..n * 4 + 4)
            .and_then(|b| b.try_into().ok())
            .map_or(0, u32::from_ne_bytes)
    }

    fn list(&self) -> u32 {
        self.word(0)
    }

    fn fields(&self) -> impl Iterator<Item = (u32, u32, u32)> {
        (0..(self.word(2) as usize).min(FIELDS)).map(|i| {
            (
                self.word(67 + i),
                self.word(67 + 2 * FIELDS + i),
                self.word(67 + FIELDS + i),
            )
        })
    }

    /// The form that puts it in front of the others.
    #[must_use]
    pub fn in_front(&self) -> Vec<u8> {
        let mut b = self.0.clone();
        b[..4].copy_from_slice(&(self.list() | PREPEND).to_ne_bytes());
        b
    }

    /// The form that removes it.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether the helper made it.
    #[must_use]
    pub fn is_ours(&self) -> bool {
        let text = self.0.get(FIXED_BYTES..).unwrap_or_default();
        // The key is the last text of every rule that the helper makes.
        let len = self.fields().find(|(f, ..)| *f == KEY).map(|(.., v)| v);
        let key = len.and_then(|l| text.get(text.len().checked_sub(l as usize)?..));
        key.is_some_and(|k| {
            [KEY_COMMAND, KEY_RING, KEY_TRY]
                .iter()
                .any(|w| k == w.as_bytes())
                || k.starts_with(KEY_FILE.as_bytes())
                || k.starts_with(KEY_READ.as_bytes())
        })
    }

    /// Whether it can keep new processes from ever being recorded.
    #[must_use]
    pub fn blinds_tasks(&self) -> bool {
        self.list() == LIST_TASK && self.word(1) == NEVER
    }

    /// Whether it drops any of the records that the helper reads. One that names no type drops them all.
    #[must_use]
    pub fn drops_records(&self) -> bool {
        // A system call, a path, a folder, a program's arguments, and the end of an event.
        const READ: [u32; 5] = [1300, 1302, 1307, 1309, 1320];
        self.list() == LIST_EXCLUDE
            && !self
                .fields()
                .any(|(f, op, v)| f == MESSAGE && op == EQUAL && !READ.contains(&v))
    }
}

/// Whom the rules for one account are about: what runs as it or as one of its containers' uids, and what was started
/// from its login.
fn whom(uid: u32, ranges: &[(u32, u32)]) -> Vec<Vec<(u32, u32, u32)>> {
    let mut who = vec![vec![(UID, EQUAL, uid)], vec![(LOGIN_UID, EQUAL, uid)]];
    who.extend(
        ranges
            .iter()
            .map(|(from, to)| vec![(UID, AT_LEAST, *from), (UID, AT_MOST, *to)]),
    );
    who
}

/// The rules for what one account does with the files of a folder that is lent to it.
#[must_use]
pub fn for_folder(uid: u32, ranges: &[(u32, u32)], loan: FolderLoanId, path: &str) -> Vec<Rule> {
    let key = format!("{KEY_FILE}{loan}");
    whom(uid, ranges)
        .into_iter()
        .map(|mut w| {
            w.splice(0..0, [(PERM, EQUAL, USES)]);
            w.push((SUCCESS, EQUAL, 1));
            Rule::with(LIST_EXIT, &EVERY_CALL, Some((DIR, path)), &w, &key)
        })
        .collect()
}

/// The rule for reads of a delivered value by anyone but these uids.
#[must_use]
pub fn for_reads(delivery: DeliveryId, path: &str, but: &[u32]) -> Rule {
    let mut fields = vec![(PERM, EQUAL, READING)];
    fields.extend(but.iter().map(|u| (UID, NOT_EQUAL, *u)));
    fields.push((SUCCESS, EQUAL, 1));
    let key = format!("{KEY_READ}{delivery}");
    Rule::with(LIST_EXIT, &EVERY_CALL, Some((WATCH, path)), &fields, &key)
}

/// The rules for refused tries of an account that has a lent folder. Their name can be anywhere: if the folder above a
/// file is closed, the kernel stops there, and a rule for the lent folder wouldn't match.
#[must_use]
pub fn for_tries(uid: u32) -> Vec<Rule> {
    let mut all = Vec::new();
    for w in whom(uid, &[]) {
        for (arch, calls) in OPENS {
            for exit in REFUSED {
                let mut fields = vec![(ARCH, EQUAL, *arch)];
                fields.extend(&w);
                fields.push((EXIT, EQUAL, exit.cast_unsigned()));
                all.push(Rule::new(LIST_EXIT, calls, &fields, KEY_TRY));
            }
        }
    }
    all
}

/// The rules for one account, with the uid ranges that its containers may use.
#[must_use]
pub fn wanted(uid: u32, ranges: &[(u32, u32)]) -> Vec<Rule> {
    let mut all = Vec::new();
    for w in whom(uid, ranges) {
        for (arch, execve, execveat) in CALLS {
            // The kernel wants the architecture before what depends on it.
            let mut fields = vec![(ARCH, EQUAL, *arch)];
            fields.extend(&w);
            fields.push((SUCCESS, EQUAL, 1));
            all.push(Rule::new(
                LIST_EXIT,
                &[*execve, *execveat],
                &fields,
                KEY_COMMAND,
            ));
        }
        all.push(Rule::new(LIST_RING, RING_CALLS, &w, KEY_RING));
    }
    all
}

/// Whether the wanted rules, and no others of the helper's, are in force: each is there, and in its list nothing that
/// isn't the helper's comes before one. The first rule that matches decides, so one in front could hide something.
#[must_use]
pub fn in_force(wanted: &[Rule], listed: &[Rule]) -> bool {
    let ours: Vec<&Rule> = listed.iter().filter(|r| r.is_ours()).collect();
    ours.len() == wanted.len()
        && wanted.iter().all(|w| ours.contains(&w))
        && [LIST_EXIT, LIST_RING].iter().all(|l| {
            listed
                .iter()
                .filter(|r| r.list() == *l)
                .skip_while(|r| r.is_ours())
                .all(|r| !r.is_ours())
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn other(list: u32, action: u32, field: Option<(u32, u32, u32)>) -> Rule {
        let mut r = Rule::new(list, &[1], field.as_slice(), "theirs");
        r.0[4..8].copy_from_slice(&action.to_ne_bytes());
        r
    }

    #[test]
    fn a_rule_in_front_of_ours_or_a_missing_one_shows() {
        let w = wanted(1001, &[(100_000, 165_535)]);
        assert_eq!(w.len(), 9);
        assert!(in_force(&w, &w));
        assert!(!in_force(&w, &w[1..]));
        assert!(!in_force(&w[1..], &w));
        let theirs = other(LIST_EXIT, NEVER, None);
        let mut after = w.clone();
        after.push(theirs.clone());
        assert!(in_force(&w, &after));
        let mut before = w.clone();
        before.insert(0, theirs);
        assert!(!in_force(&w, &before));
        assert!(in_force(&[], &[]));
    }

    #[test]
    fn rules_that_blind_the_kernel_are_known() {
        assert!(other(LIST_TASK, NEVER, None).blinds_tasks());
        assert!(!other(LIST_EXIT, NEVER, None).blinds_tasks());
        assert!(other(LIST_EXCLUDE, NEVER, None).drops_records());
        for (kind, drops) in [(1300, true), (1309, true), (1327, false), (1112, false)] {
            let r = other(LIST_EXCLUDE, NEVER, Some((MESSAGE, EQUAL, kind)));
            assert_eq!(r.drops_records(), drops, "{kind}");
        }
    }

    #[test]
    fn a_listed_rule_reads_back() {
        let loan = FolderLoanId::from_parts(1, [1; 10]).unwrap();
        for r in wanted(7, &[])
            .into_iter()
            .chain(for_folder(7, &[(9, 10)], loan, "/srv/site"))
            .chain(for_tries(7))
            .chain([for_reads(
                DeliveryId::from_parts(1, [1; 10]).unwrap(),
                "/etc/site/db",
                &[0, 33],
            )])
        {
            assert!(r.is_ours());
            assert_eq!(Rule::listed(r.bytes()), Some(r.clone()));
            assert_eq!(Rule::listed(&r.bytes()[..r.bytes().len() - 1]), None);
            assert_eq!(&r.in_front()[4..], &r.bytes()[4..]);
        }
        assert_eq!(Rule::listed(&[]), None);
    }
}
