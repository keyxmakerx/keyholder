//! What was recorded, on this machine, for root only: one JSON object a line, in files that are added to and never
//! changed.

use super::files::{Deed, Flooded, Found};
use super::parse::Event;
use crate::records;
use kh_core::id::HostId;
use rustix::fs::OFlags;
use serde::Serialize;
use std::fs::{self, DirBuilder, File};
use std::io::{self, BufWriter, ErrorKind, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const FILE_BYTES: u64 = 16 * 1024 * 1024;
const AGE: Duration = Duration::from_secs(90 * 24 * 60 * 60);
const ALL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// One line.
#[derive(Debug, Serialize)]
#[serde(tag = "what", rename_all = "snake_case")]
pub enum Line<'a> {
    /// Something an account did.
    Did(&'a Event),
    /// Something was done with a file in a lent folder. The same again within a batch isn't written again.
    File(&'a Deed),
    /// What the helper found when it looked at a file that is different now.
    Found(&'a Found),
    /// An account made very many refused tries. Those outside lent folders are counted only here.
    Flood(&'a Flooded),
    /// Recording works from here on.
    On {
        /// When, in Unix milliseconds.
        at: u64,
    },
    /// Recording doesn't work from here on.
    Off {
        /// When, in Unix milliseconds.
        at: u64,
        /// Why.
        why: &'a str,
    },
    /// The rules were gone from the kernel, and were put back.
    RulesPutBack {
        /// When, in Unix milliseconds.
        at: u64,
    },
    /// The lines since the last such mark are in this batch for Keyholder. With number 0: they are in none, and what
    /// follows is for this Keyholder.
    Batch {
        /// When, in Unix milliseconds.
        at: u64,
        /// This machine's id at that Keyholder.
        host: HostId,
        /// The batch's number.
        number: u64,
        /// What the hash starts with.
        salt: &'a str,
        /// The SHA-256 of `salt` and the lines, each with its line end.
        sha256: &'a str,
    },
}

/// Now, in Unix milliseconds.
#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The folder with the files.
#[derive(Debug)]
pub struct Log {
    dir: PathBuf,
    file: Option<BufWriter<File>>,
    len: u64,
    dirty: bool,
}

impl Log {
    /// Opens the folder, and makes it if it isn't there. Its parent is the helper's own folder.
    ///
    /// # Errors
    ///
    /// It can't be made.
    pub fn open(dir: &Path) -> io::Result<Self> {
        match DirBuilder::new().mode(0o700).create(dir) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        Ok(Self {
            dir: dir.to_owned(),
            file: None,
            len: 0,
            dirty: false,
        })
    }

    fn file(&mut self) -> io::Result<&mut BufWriter<File>> {
        if self.len >= FILE_BYTES {
            self.sync()?;
            self.file = None;
        }
        if self.file.is_none() {
            // A name that sorts by time and is never used twice.
            let mut at = now_ms();
            let f = loop {
                let path = self.dir.join(format!("activity-{at:015}.log"));
                match records::open(&path, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL) {
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => at += 1,
                    f => break f?,
                }
            };
            File::open(&self.dir)?.sync_all()?;
            self.len = 0;
            self.file = Some(BufWriter::new(f));
        }
        self.file.as_mut().ok_or_else(|| ErrorKind::NotFound.into())
    }

    /// Adds a line, and returns its text. It is on the disk after the next [`Log::sync`].
    ///
    /// # Errors
    ///
    /// It can't be written, and then this and earlier lines may be gone.
    pub fn add(&mut self, line: &Line<'_>) -> io::Result<Vec<u8>> {
        let mut text = serde_json::to_vec(line)?;
        text.push(b'\n');
        let r = self.file().and_then(|f| f.write_all(&text));
        self.len += text.len() as u64;
        self.dirty = true;
        self.after(r).map(|()| text)
    }

    /// Puts everything on the disk.
    ///
    /// # Errors
    ///
    /// As [`Log::add`].
    pub fn sync(&mut self) -> io::Result<()> {
        if !std::mem::take(&mut self.dirty) {
            return Ok(());
        }
        let r = self.file.as_mut().map_or(Ok(()), |f| {
            f.flush()?;
            f.get_ref().sync_data()
        });
        self.after(r)
    }

    /// After a failure the next line goes to a new file, since this one may end in half a line.
    fn after(&mut self, r: io::Result<()>) -> io::Result<()> {
        if r.is_err()
            && let Some(f) = self.file.take()
        {
            // Without writing what is left in memory again.
            drop(f.into_parts());
        }
        r
    }

    /// Removes files that are too old, and then the oldest until the rest fits.
    ///
    /// # Errors
    ///
    /// The folder can't be read, or a file can't be removed.
    pub fn prune(&self) -> io::Result<()> {
        self.prune_to(SystemTime::now(), ALL_BYTES)
    }

    /// The files, in no order. Their names sort by time.
    ///
    /// # Errors
    ///
    /// The folder can't be read.
    pub fn files(&self) -> io::Result<Vec<PathBuf>> {
        let mut all = Vec::new();
        for e in fs::read_dir(&self.dir)? {
            let e = e?;
            if e.file_name().to_string_lossy().starts_with("activity-") {
                all.push(e.path());
            }
        }
        Ok(all)
    }

    fn prune_to(&self, now: SystemTime, most: u64) -> io::Result<()> {
        let mut all = Vec::new();
        for f in self.files()? {
            let m = fs::metadata(&f)?;
            all.push((f, m.len(), m.modified()?));
        }
        all.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        let mut total = 0;
        // The newest is the one in use.
        for (i, (path, len, at)) in all.into_iter().enumerate() {
            total += len;
            let old = now.duration_since(at).is_ok_and(|a| a > AGE);
            if i > 0 && (old || total > most) {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn files(d: &Path) -> Vec<PathBuf> {
        let mut v: Vec<_> = fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn lines_go_to_files_for_root_alone_and_the_oldest_go_first() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("activity");
        let mut l = Log::open(&dir).unwrap();
        for _ in 0..3 {
            l.add(&Line::On { at: 1 }).unwrap();
            l.add(&Line::Off { at: 2, why: "x\n" }).unwrap();
            l.sync().unwrap();
            // As if it were full.
            l.len = FILE_BYTES;
        }
        let f = files(&dir);
        assert_eq!(f.len(), 3);
        let text = fs::read_to_string(&f[0]).unwrap();
        assert_eq!(
            text,
            "{\"what\":\"on\",\"at\":1}\n{\"what\":\"off\",\"at\":2,\"why\":\"x\\n\"}\n"
        );
        assert_eq!(
            fs::metadata(&f[0]).unwrap().permissions().mode() & 0o777,
            0o600
        );
        l.prune_to(SystemTime::now(), text.len() as u64 * 2)
            .unwrap();
        assert_eq!(files(&dir), f[1..]);
        l.prune_to(SystemTime::now() + AGE * 2, ALL_BYTES).unwrap();
        assert_eq!(files(&dir), f[2..]);
    }

    #[test]
    fn after_a_full_disk_the_next_line_is_whole() {
        let d = tempfile::tempdir().unwrap();
        let mut l = Log::open(&d.path().join("activity")).unwrap();
        l.file = Some(BufWriter::new(
            fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        ));
        l.add(&Line::On { at: 1 }).unwrap();
        assert!(l.sync().is_err());
        l.add(&Line::On { at: 2 }).unwrap();
        l.sync().unwrap();
        let text = fs::read_to_string(&files(&l.dir)[0]).unwrap();
        assert_eq!(text, "{\"what\":\"on\",\"at\":2}\n");
    }
}
