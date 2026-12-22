//! Follows the vault's audit file and picks out what the audit match needs: every successful read
//! of a lendable key and every loan token minted.
//!
//! The follower survives what happens to a log file. A file renamed away is read to its end before
//! the new one is started, also when that happened while Keyholder was down, as long as the renamed
//! file is still beside it, uncompressed. A file cut short, or a renamed file that is gone, is
//! reported as a gap rather than guessed at. Half a line is left for the next poll.
//!
//! Entries hold no value and no token: the vault hashes both before it writes them. The accessors
//! must be plain (`hmac_accessor = "false"` on the audit device), or nothing can be matched.

use std::fs::{File, Metadata};
use std::io::{self, BufRead as _, BufReader, Read as _, Seek as _, SeekFrom};
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::layout::{KEY_PREFIX, KV_MOUNT, LOAN_ROLE};

/// The most lines one poll reads, so that a long backlog does not hold everything in memory.
const LINES_PER_POLL: usize = 5000;
/// The longest line read. The vault refuses requests over 32 MiB, and hashes most of what it logs.
const LINE_MAX: u64 = 40 * 1024 * 1024;
/// How many of a file's first bytes identify it, beside its inode.
const HEAD_BYTES: usize = 256;
/// How long a gap's text grows before the rest is left out.
const GAP_MAX: usize = 300;
const AND_MORE: &str = "; and more";

/// Where the follower is: which file, and how far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    /// The file's inode.
    pub inode: u64,
    /// Bytes read, always up to the end of a line.
    pub pos: u64,
    /// The SHA-256 of the file's first 256 bytes, once that many were read. An inode is used
    /// again after a file is deleted; its first line, with a time and a request id, is not.
    pub head: Option<[u8; 32]>,
}

/// What an entry records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    /// A key was read. The text is what follows `kv/data/kh/` in the path.
    Read {
        /// The key's id, as the path has it.
        key: String,
    },
    /// A loan token was minted. The accessor is the new token's.
    Mint,
}

/// One successful read or mint in the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The vault's id for the request.
    pub audit_id: String,
    /// When the vault answered, in Unix milliseconds.
    pub at_ms: i64,
    /// What happened.
    pub what: What,
    /// The accessor of the token that read, or of the token minted. `None` when the vault hid it.
    pub accessor: Option<String>,
    /// The address the vault saw the request come from.
    pub remote: String,
}

/// What one poll found.
#[derive(Debug, Clone, Default)]
pub struct Batch {
    /// Reads and mints, in the file's order.
    pub entries: Vec<Entry>,
    /// This is the first time the file is followed: it starts at the file's end.
    pub started: bool,
    /// Some of the log could not be read: what happened, and which bytes.
    pub gap: Option<String>,
    /// Some entry had a plain accessor, so matching can work.
    pub plain: bool,
    /// Some entry had a hashed accessor.
    pub hidden: bool,
    /// Everything the vault has written so far was read.
    pub caught_up: bool,
    /// Where the follower is now.
    pub cursor: Option<Cursor>,
}

impl Batch {
    /// Notes a part that could not be read, beside any noted before. A file full of them is cut short.
    fn missed(&mut self, what: String) {
        match &mut self.gap {
            None => self.gap = Some(what),
            Some(g) if g.len() < GAP_MAX => {
                g.push_str("; ");
                g.push_str(&what);
            }
            Some(g) if !g.ends_with(AND_MORE) => g.push_str(AND_MORE),
            Some(_) => {}
        }
    }
}

#[derive(Debug)]
struct Open {
    file: File,
    inode: u64,
    pos: u64,
    head: Option<[u8; 32]>,
}

/// Follows one audit file. All of its work blocks on the disk.
#[derive(Debug)]
pub struct Follower {
    path: PathBuf,
    resume: Option<Cursor>,
    open: Option<Open>,
    /// Renamed files read to their end on the way to the live one, so none is read twice.
    done: Vec<u64>,
}

impl Follower {
    /// A follower of `path` that goes on from `resume`, or starts at the end of the file.
    #[must_use]
    pub fn new(path: PathBuf, resume: Option<Cursor>) -> Self {
        Self {
            path,
            resume,
            open: None,
            done: Vec::new(),
        }
    }

    /// Reads what is new.
    ///
    /// # Errors
    ///
    /// The file is missing or cannot be read.
    pub fn poll(&mut self) -> io::Result<Batch> {
        let mut batch = Batch::default();
        let mut open = match self.open.take() {
            Some(o) => o,
            None => self.start(&mut batch)?,
        };
        let result = self.read_on(&mut open, &mut batch);
        batch.cursor = Some(Cursor {
            inode: open.inode,
            pos: open.pos,
            head: open.head,
        });
        self.open = Some(open);
        result.map(|()| batch)
    }

    fn start(&mut self, batch: &mut Batch) -> io::Result<Open> {
        let Some(c) = self.resume else {
            let file = File::open(&self.path)?;
            let meta = file.metadata()?;
            let pos = last_line_end(&file, meta.len())?;
            batch.started = true;
            return Ok(Open {
                head: head(&file, pos)?,
                inode: meta.ino(),
                file,
                pos,
            });
        };
        let mut paths = vec![self.path.clone()];
        paths.extend(self.siblings()?.into_iter().map(|s| s.path));
        for p in paths {
            let Ok(file) = File::open(&p) else { continue };
            let meta = file.metadata()?;
            if meta.ino() == c.inode && meta.len() >= c.pos && head(&file, c.pos)? == c.head {
                return Ok(Open {
                    file,
                    inode: c.inode,
                    pos: c.pos,
                    head: c.head,
                });
            }
        }
        let open = open_at_start(&self.path)?;
        batch.missed(format!(
            "the audit file Keyholder was reading was moved away or emptied, and anything after byte {} of it was not \
             read",
            c.pos
        ));
        Ok(open)
    }

    fn read_on(&mut self, open: &mut Open, batch: &mut Batch) -> io::Result<()> {
        let mut lines = LINES_PER_POLL;
        loop {
            // Looked at before reading to the end: once the vault writes to a new file it has
            // closed the old one, so the old one's end is then its last.
            let moved = match std::fs::metadata(&self.path) {
                Ok(m) => m.ino() != open.inode && m.len() > 0,
                Err(e) if e.kind() == io::ErrorKind::NotFound => false,
                Err(e) => return Err(e),
            };
            let len = open.file.metadata()?.len();
            if len < open.pos || (open.head.is_some() && head(&open.file, open.pos)? != open.head) {
                batch.missed(format!(
                    "the audit file was emptied in place, and anything after byte {} of the old one was not read",
                    open.pos
                ));
                open.pos = 0;
                open.head = None;
            }
            if !read_lines(open, &mut lines, batch)? {
                return Ok(()); // More to read than one poll takes.
            }
            if !moved {
                batch.caught_up = true;
                return Ok(());
            }
            let end = open.file.metadata()?.len();
            if end > open.pos {
                batch.missed(format!(
                    "a rotated audit file ends in the middle of a line, bytes {} to {end}",
                    open.pos
                ));
            }
            self.done.push(open.inode);
            *open = self.next_after(open, batch)?;
        }
    }

    /// The file written after `open`: the oldest renamed one newer than it, or the live file.
    fn next_after(&mut self, open: &Open, batch: &mut Batch) -> io::Result<Open> {
        let ended = open.file.metadata()?.modified()?;
        let live = std::fs::metadata(&self.path)?;
        let mut later: Vec<Sibling> = self
            .siblings()?
            .into_iter()
            .filter(|s| {
                s.inode != live.ino() && s.modified >= ended && !self.done.contains(&s.inode)
            })
            .collect();
        later.sort_by_key(|s| s.modified);
        if later.iter().any(|s| s.compressed) {
            batch.missed("a rotated audit file was compressed before it was read".to_owned());
        }
        match later.iter().find(|s| !s.compressed) {
            Some(s) => open_at_start(&s.path),
            None => {
                self.done.clear();
                open_at_start(&self.path)
            }
        }
    }

    /// The renamed files beside the live one: those whose name starts with its name.
    fn siblings(&self) -> io::Result<Vec<Sibling>> {
        let dir = match self.path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        let stem = self
            .path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut out = Vec::new();
        for e in std::fs::read_dir(dir)? {
            let e = e?;
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if path == self.path || !name.starts_with(&stem) {
                continue;
            }
            let Ok(meta) = std::fs::metadata(&path) else {
                continue; // Removed since the listing.
            };
            if meta.is_file() {
                out.push(Sibling::new(path, &name, &meta)?);
            }
        }
        Ok(out)
    }
}

#[derive(Debug)]
struct Sibling {
    path: PathBuf,
    inode: u64,
    modified: SystemTime,
    compressed: bool,
}

impl Sibling {
    fn new(path: PathBuf, name: &str, meta: &Metadata) -> io::Result<Self> {
        Ok(Self {
            path,
            inode: meta.ino(),
            modified: meta.modified()?,
            compressed: [".gz", ".xz", ".zst", ".bz2"]
                .iter()
                .any(|x| name.ends_with(x)),
        })
    }
}

fn open_at_start(path: &Path) -> io::Result<Open> {
    let file = File::open(path)?;
    Ok(Open {
        inode: file.metadata()?.ino(),
        file,
        pos: 0,
        head: None,
    })
}

/// The hash of the first [`HEAD_BYTES`], or `None` while fewer than that were read.
fn head(file: &File, pos: u64) -> io::Result<Option<[u8; 32]>> {
    if pos < HEAD_BYTES as u64 {
        return Ok(None);
    }
    let mut b = [0u8; HEAD_BYTES];
    file.read_exact_at(&mut b, 0)?;
    Ok(Some(Sha256::digest(b).into()))
}

/// Just after the last newline at or before `len`.
fn last_line_end(file: &File, len: u64) -> io::Result<u64> {
    let mut end = len;
    let mut buf = vec![0u8; 64 * 1024];
    while end > 0 {
        let n = usize::try_from(end).unwrap_or(usize::MAX).min(buf.len());
        let from = end - n as u64;
        file.read_exact_at(&mut buf[..n], from)?;
        if let Some(i) = buf[..n].iter().rposition(|b| *b == b'\n') {
            return Ok(from + i as u64 + 1);
        }
        end = from;
    }
    Ok(0)
}

/// Reads whole lines to the end of the file. False if `lines` ran out first.
fn read_lines(open: &mut Open, lines: &mut usize, batch: &mut Batch) -> io::Result<bool> {
    open.file.seek(SeekFrom::Start(open.pos))?;
    let mut r = BufReader::with_capacity(256 * 1024, &open.file);
    let mut line = Vec::new();
    let done = loop {
        if *lines == 0 {
            break false;
        }
        line.clear();
        let n = (&mut r).take(LINE_MAX).read_until(b'\n', &mut line)?;
        if line.last() != Some(&b'\n') {
            if (n as u64) < LINE_MAX {
                break true; // Nothing more, or half a line.
            }
            // Too long to be the vault's. Step over it, and say so.
            let from = open.pos;
            open.pos += n as u64;
            batch.missed(format!(
                "the audit file has a line too long to read, bytes {from} to {}",
                open.pos
            ));
            continue;
        }
        let from = open.pos;
        open.pos += n as u64;
        *lines -= 1;
        if let Err(what) = take_line(&line, batch) {
            batch.missed(format!(
                "the audit file has {what}, bytes {from} to {}",
                open.pos
            ));
        }
    };
    open.head = head(&open.file, open.pos)?;
    Ok(done)
}

#[derive(Deserialize)]
struct Line {
    #[serde(default)]
    time: String,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    auth: Option<Auth>,
    #[serde(default)]
    request: Option<Request>,
    #[serde(default)]
    response: Option<Response>,
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
struct Auth {
    #[serde(default)]
    accessor: String,
}

#[derive(Deserialize)]
struct Request {
    #[serde(default)]
    id: String,
    #[serde(default)]
    operation: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    remote_address: String,
}

#[derive(Deserialize)]
struct Response {
    #[serde(default)]
    auth: Option<Auth>,
    #[serde(default)]
    wrap_info: Option<Wrap>,
}

#[derive(Deserialize)]
struct Wrap {
    #[serde(default)]
    wrapped_accessor: String,
}

/// Takes what the line has. The error says what is wrong with it.
fn take_line(line: &[u8], batch: &mut Batch) -> Result<(), &'static str> {
    let line = line.trim_ascii();
    if line.is_empty() {
        return Ok(());
    }
    if let Ok(l) = serde_json::from_slice::<Line>(line) {
        return take_entry(l, batch);
    }
    // A vault that stopped while writing leaves half an entry, and its next start writes the
    // following one straight after it. The half was never answered: the vault writes an answer's
    // entry before it sends the answer.
    const START: &[u8] = b"{\"time\":";
    let next = (1..line.len()).find(|i| line[*i..].starts_with(START));
    match next.and_then(|i| serde_json::from_slice::<Line>(&line[i..]).ok()) {
        Some(l) => take_entry(l, batch),
        None => Err("a line Keyholder can't read"),
    }
}

/// An accessor as matching can use it: `None` if the vault hashed it.
fn plain(accessor: &str) -> Option<String> {
    (!accessor.is_empty() && !accessor.contains(':')).then(|| accessor.to_owned())
}

fn take_entry(l: Line, batch: &mut Batch) -> Result<(), &'static str> {
    let by = l.auth.as_ref().map(|a| a.accessor.as_str()).unwrap_or("");
    if !by.is_empty() {
        match plain(by) {
            Some(_) => batch.plain = true,
            None => batch.hidden = true,
        }
    }
    // Only an answer without an error gave anything out.
    if l.kind != "response" || !l.error.is_empty() {
        return Ok(());
    }
    let Some(req) = l.request else { return Ok(()) };
    let path = req.path.trim_start_matches('/');
    let key = path.strip_prefix(&format!("{KV_MOUNT}/data/{KEY_PREFIX}/"));
    let (what, accessor) = match key {
        Some(key) if req.operation == "read" => (
            What::Read {
                key: key.to_owned(),
            },
            plain(by),
        ),
        _ if path == format!("auth/token/create/{LOAN_ROLE}") => {
            let made = l.response.and_then(|r| {
                r.wrap_info
                    .map(|w| w.wrapped_accessor)
                    .or(r.auth.map(|a| a.accessor))
            });
            (What::Mint, plain(&made.unwrap_or_default()))
        }
        _ => return Ok(()),
    };
    let at_ms = OffsetDateTime::parse(&l.time, &Rfc3339)
        .ok()
        .and_then(|t| i64::try_from(t.unix_timestamp_nanos() / 1_000_000).ok());
    let Some(at_ms) = at_ms.filter(|_| !req.id.is_empty() && req.id.len() <= 128) else {
        return Err("an entry without a time or an id");
    };
    batch.entries.push(Entry {
        audit_id: req.id,
        at_ms,
        what,
        accessor,
        remote: req.remote_address,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::fs::OpenOptions;
    use std::io::Write as _;

    /// Shaped like OpenBao 2.7.1's own entries, cut down to the fields that matter plus a value it hashed.
    fn read_line(id: &str, accessor: &str, error: &str) -> String {
        let error = if error.is_empty() {
            String::new()
        } else {
            format!(r#","error":"{error}""#)
        };
        format!(
            r#"{{"time":"2026-12-21T20:57:28.549930112Z","type":"response","auth":{{"client_token":"hmac-sha256:a2","accessor":"{accessor}","token_type":"service"}},"request":{{"id":"{id}","operation":"read","path":"kv/data/kh/k_01mad6a85snmkt91cxqhay5fnq","namespace":{{"id":"root"}},"remote_address":"172.17.0.1"}},"response":{{"data":{{"data":{{"value":"hmac-sha256:41"}}}}}}{error}}}"#
        ) + "\n"
    }

    fn mint_line(id: &str, made: &str) -> String {
        format!(
            r#"{{"time":"2026-12-21T20:57:28.440184678Z","type":"response","auth":{{"accessor":"62qyoPqZn1a33DVa9kraJJZh"}},"request":{{"id":"{id}","operation":"update","path":"auth/token/create/kh-loan","remote_address":"172.17.0.1"}},"response":{{{made}}}}}"#
        ) + "\n"
    }

    fn append(p: &Path, s: &str) {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .unwrap()
            .write_all(s.as_bytes())
            .unwrap();
    }

    fn ids(b: &Batch) -> Vec<&str> {
        b.entries.iter().map(|e| e.audit_id.as_str()).collect()
    }

    /// A followed file with one old entry in it, already started.
    fn started() -> (tempfile::TempDir, PathBuf, Follower) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        append(&path, &read_line("old", "A", ""));
        let mut f = Follower::new(path.clone(), None);
        let b = f.poll().unwrap();
        assert!(b.started && b.caught_up && b.entries.is_empty() && b.gap.is_none());
        (dir, path, f)
    }

    #[test]
    fn takes_reads_and_mints_and_nothing_else() {
        let (_d, path, mut f) = started();
        append(&path, &read_line("r1", "Acc1", ""));
        append(&path, &read_line("refused", "Acc1", "permission denied"));
        append(
            &path,
            &read_line("asked", "Acc1", "")
                .replace("\"response\",\"auth\"", "\"request\",\"auth\""),
        );
        append(
            &path,
            &read_line("written", "Acc1", "").replace("\"read\"", "\"create\""),
        );
        append(
            &path,
            &mint_line(
                "m1",
                r#""wrap_info":{"accessor":"W","wrapped_accessor":"New1"}"#,
            ),
        );
        // A mint that skipped the wrapping, as a thief's might.
        append(&path, &mint_line("m2", r#""auth":{"accessor":"New2"}"#));
        let b = f.poll().unwrap();
        assert_eq!(ids(&b), ["r1", "m1", "m2"]);
        assert!(b.plain && !b.hidden && b.gap.is_none());
        assert_eq!(b.entries[0].accessor.as_deref(), Some("Acc1"));
        assert_eq!(b.entries[0].at_ms, 1_797_886_648_549);
        assert_eq!(b.entries[0].remote, "172.17.0.1");
        assert_eq!(
            b.entries[0].what,
            What::Read {
                key: "k_01mad6a85snmkt91cxqhay5fnq".into()
            }
        );
        assert_eq!(b.entries[1].accessor.as_deref(), Some("New1"));
        assert_eq!(b.entries[2].accessor.as_deref(), Some("New2"));
        assert!(f.poll().unwrap().entries.is_empty());
    }

    #[test]
    fn a_hashed_accessor_is_said_to_be_hidden() {
        let (_d, path, mut f) = started();
        append(&path, &read_line("r1", "hmac-sha256:aa", ""));
        let b = f.poll().unwrap();
        assert!(b.hidden && !b.plain);
        assert_eq!(b.entries[0].accessor, None);
    }

    #[test]
    fn half_a_line_waits_for_the_rest() {
        let (_d, path, mut f) = started();
        let line = read_line("r1", "A", "");
        append(&path, &line[..100]);
        assert!(f.poll().unwrap().entries.is_empty());
        append(&path, &line[100..]);
        let b = f.poll().unwrap();
        assert_eq!(ids(&b), ["r1"]);
        assert!(b.gap.is_none());
    }

    #[test]
    fn a_vault_that_stopped_mid_line_does_not_hide_the_next_entry() {
        let (_d, path, mut f) = started();
        append(&path, &read_line("cut", "A", "")[..100]);
        append(&path, &read_line("r1", "A", ""));
        let b = f.poll().unwrap();
        assert_eq!(ids(&b), ["r1"]);
        assert!(b.gap.is_none());
        append(&path, "not json\n");
        assert!(f.poll().unwrap().gap.is_some());
    }

    #[test]
    fn a_restart_goes_on_from_the_cursor() {
        let (_d, path, mut f) = started();
        append(&path, &read_line("r1", "A", ""));
        let c = f.poll().unwrap().cursor;
        append(&path, &read_line("r2", "A", ""));
        let b = Follower::new(path, c).poll().unwrap();
        assert_eq!(ids(&b), ["r2"]);
        assert!(!b.started && b.gap.is_none());
    }

    #[test]
    fn rotation_by_rename_loses_nothing() {
        let (_d, path, mut f) = started();
        let old = path.with_extension("log.1");
        std::fs::rename(&path, &old).unwrap();
        // The vault keeps writing to the renamed file until it is told to reopen.
        append(&old, &read_line("r1", "A", ""));
        assert_eq!(ids(&f.poll().unwrap()), ["r1"]);
        append(&path, "");
        append(&old, &read_line("r2", "A", ""));
        assert_eq!(ids(&f.poll().unwrap()), ["r2"]);
        append(&old, &read_line("r3", "A", ""));
        append(&path, &read_line("r4", "A", ""));
        let b = f.poll().unwrap();
        assert_eq!(ids(&b), ["r3", "r4"]);
        assert!(b.caught_up && b.gap.is_none());
    }

    #[test]
    fn rotations_while_keyholder_was_down_are_caught_up() {
        let (_d, path, mut f) = started();
        append(&path, &read_line("r1", "A", ""));
        let c = f.poll().unwrap().cursor;
        drop(f);
        let step = std::time::Duration::from_millis(20);
        append(&path, &read_line("r2", "A", ""));
        std::fs::rename(&path, path.with_extension("log.2")).unwrap();
        std::thread::sleep(step);
        append(&path, &read_line("r3", "A", ""));
        std::fs::rename(&path, path.with_extension("log.1")).unwrap();
        std::thread::sleep(step);
        append(&path, &read_line("r4", "A", ""));
        let b = Follower::new(path, c).poll().unwrap();
        assert_eq!(ids(&b), ["r2", "r3", "r4"]);
        assert!(b.caught_up && b.gap.is_none(), "{b:?}");
    }

    #[test]
    fn a_file_that_is_gone_or_emptied_is_a_gap() {
        let (_d, path, mut f) = started();
        append(&path, &read_line("r1", "A", ""));
        let c = f.poll().unwrap().cursor;
        let at = format!("after byte {} of", c.unwrap().pos);
        // Emptied in place, then written past the old position.
        std::fs::write(&path, "").unwrap();
        for i in 0..5 {
            append(&path, &read_line(&format!("n{i}"), "A", ""));
        }
        let b = f.poll().unwrap();
        assert!(b.gap.unwrap().contains(&at));
        assert_eq!(b.entries.len(), 5);
        assert!(f.poll().unwrap().gap.is_none());

        let b = Follower::new(path.clone(), c).poll().unwrap();
        assert!(b.gap.unwrap().contains(&at) && b.entries.len() == 5);

        // Each part that was missed is named, up to a point.
        let from = std::fs::metadata(&path).unwrap().len();
        append(&path, "nonsense\n");
        append(&path, "more nonsense\n");
        let why = f.poll().unwrap().gap.unwrap();
        assert!(
            why.contains(&format!("bytes {from} to {};", from + 9)),
            "{why}"
        );
        assert_eq!(why.matches("can't read").count(), 2, "{why}");
        for _ in 0..100 {
            append(&path, "nonsense\n");
        }
        let why = f.poll().unwrap().gap.unwrap();
        assert!(why.len() < 500 && why.ends_with("; and more"), "{why}");

        std::fs::remove_file(&path).unwrap();
        assert!(Follower::new(path, c).poll().is_err());
    }
}
