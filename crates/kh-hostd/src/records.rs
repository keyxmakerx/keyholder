//! What the helper keeps on the machine: the log of runs, each run's output, and the one result that Keyholder may not
//! have yet. Only root can read any of it.

use crate::run::{Ended, Outcome};
use kh_core::id::RootRunId;
use rustix::fs::{Mode, OFlags};
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, File};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How big one log file gets.
const LOG_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// How many full log files are kept beside the current one: 64 MiB in all.
const OLD_LOGS: u32 = 7;
/// How long output is kept.
const OUTPUT_AGE: Duration = Duration::from_secs(90 * 24 * 60 * 60);
/// How much output is kept, all runs together.
const OUTPUT_BYTES: u64 = 1024 * 1024 * 1024;
/// Free space below which the owner is warned.
const LOW_BYTES: u64 = 512 * 1024 * 1024;

/// The owner's signature on a run, as Keyholder passed it on. Kept as evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    /// Which passkey.
    pub passkey: String,
    /// The number in the signed challenge, in hex.
    pub nonce: String,
    /// The browser's answer.
    pub assertion: String,
}

/// How a run ended, in the form that Keyholder's result route takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// `exited`, `killed`, `timed_out` or `not_started`.
    pub outcome: String,
    /// Only for `exited`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub exit_code: Option<u8>,
    /// How long it ran.
    pub duration_ms: u32,
    /// How much it printed.
    pub output_bytes: u32,
    /// SHA-256 of all it printed, in hex.
    pub output_sha256: String,
}

impl Report {
    /// A run that was recorded as starting, but whose program never ran.
    #[must_use]
    pub fn not_started() -> Self {
        Self {
            outcome: "not_started".to_owned(),
            exit_code: None,
            duration_ms: 0,
            output_bytes: 0,
            output_sha256: crate::program::hash(b""),
        }
    }
}

impl From<&Outcome> for Report {
    fn from(o: &Outcome) -> Self {
        let (outcome, exit_code) = match o.ended {
            Ended::Exit(c) => match u8::try_from(c) {
                Ok(c) => ("exited", Some(c)),
                Err(_) => ("killed", None),
            },
            Ended::Signal(_) => ("killed", None),
            Ended::Timeout => ("timed_out", None),
        };
        Self {
            outcome: outcome.to_owned(),
            exit_code,
            duration_ms: u32::try_from(o.took.as_millis()).unwrap_or(u32::MAX),
            output_bytes: u32::try_from(o.output_bytes).unwrap_or(u32::MAX),
            output_sha256: o.output_sha256.clone(),
        }
    }
}

/// The run that Keyholder may not have the result of. While there is one, nothing else starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Open {
    /// The run.
    pub id: RootRunId,
    /// Its result. `None` while it runs, or if the helper stopped during the run.
    pub report: Option<Report>,
}

#[derive(Serialize)]
#[serde(tag = "what", rename_all = "snake_case")]
enum Line<'a> {
    Start {
        at: u64,
        /// The exact text that was signed.
        run: &'a str,
        approval: &'a Approval,
    },
    End {
        at: u64,
        id: RootRunId,
        report: &'a Report,
        output_whole: bool,
        cleared: bool,
    },
    Lost {
        at: u64,
        id: RootRunId,
    },
}

/// Why a run can't start.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    /// Another run's result isn't delivered yet.
    #[error("the result of {0} hasn't reached Keyholder yet")]
    Busy(RootRunId),
    /// The records can't be written.
    #[error("the records on this machine can't be written: {0}")]
    Io(#[from] io::Error),
}

/// The records' folder. The helper is one process, so nothing else writes here.
#[derive(Debug)]
pub struct Records {
    dir: PathBuf,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Opens a file that only root can read. Never follows a link.
pub(crate) fn open(path: &Path, flags: OFlags) -> io::Result<File> {
    let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let f = File::from(rustix::fs::open(path, flags, Mode::RUSR | Mode::WUSR)?);
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != rustix::process::geteuid().as_raw() || m.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("{} isn't root's alone", path.display()),
        ));
    }
    Ok(f)
}

pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

pub(crate) fn gone_is_fine(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// Puts new contents in a file that only root can read, so that a crash leaves the old or the new, never half.
pub(crate) fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("new");
    gone_is_fine(fs::remove_file(&tmp))?;
    let mut f = open(&tmp, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    sync_dir(path.parent().unwrap_or(Path::new("/")))
}

impl Records {
    /// Opens the folder, and makes it if it isn't there.
    ///
    /// # Errors
    ///
    /// It can't be made, or someone other than root could get in.
    pub fn open(dir: &Path) -> io::Result<Self> {
        for d in [dir.to_owned(), dir.join("output")] {
            match DirBuilder::new().mode(0o700).create(&d) {
                Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
                _ => {}
            }
            let m = fs::symlink_metadata(&d)?;
            if !m.is_dir()
                || m.uid() != rustix::process::geteuid().as_raw()
                || m.mode() & 0o077 != 0
            {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!("{} isn't root's alone", d.display()),
                ));
            }
        }
        Ok(Self {
            dir: dir.to_owned(),
        })
    }

    fn log(&self) -> PathBuf {
        self.dir.join("runs.log")
    }

    fn old_log(&self, n: u32) -> PathBuf {
        self.dir.join(format!("runs.log.{n}"))
    }

    fn rotate(&self) -> io::Result<()> {
        gone_is_fine(fs::remove_file(self.old_log(OLD_LOGS)))?;
        for n in (1..OLD_LOGS).rev() {
            gone_is_fine(fs::rename(self.old_log(n), self.old_log(n + 1)))?;
        }
        fs::rename(self.log(), self.old_log(1))
    }

    /// Adds one line, and returns once it is on the disk.
    fn append(&self, line: &Line<'_>) -> io::Result<()> {
        let mut text = serde_json::to_vec(line)?;
        text.push(b'\n');
        let add = OFlags::RDWR | OFlags::APPEND | OFlags::CREATE;
        let mut f = open(&self.log(), add)?;
        let mut len = f.metadata()?.len();
        if len > 0 && len + text.len() as u64 > LOG_FILE_BYTES {
            self.rotate()?;
            f = open(&self.log(), add)?;
            len = 0;
        }
        if len > 0 {
            // A crash can leave half a line. Close it off, so that it spoils no other.
            f.seek(SeekFrom::End(-1))?;
            let mut last = [0];
            f.read_exact(&mut last)?;
            if last != *b"\n" {
                text.insert(0, b'\n');
            }
        }
        f.write_all(&text)?;
        f.sync_all()?;
        sync_dir(&self.dir)
    }

    fn open_path(&self) -> PathBuf {
        self.dir.join("open.json")
    }

    fn set_open(&self, open_run: &Open) -> io::Result<()> {
        replace(&self.open_path(), &serde_json::to_vec(open_run)?)
    }

    /// The run whose result may not have reached Keyholder.
    ///
    /// # Errors
    ///
    /// It can't be read, so nothing may start.
    pub fn open_run(&self) -> io::Result<Option<Open>> {
        let mut f = match open(&self.open_path(), OFlags::RDONLY) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            f => f?,
        };
        let mut text = String::new();
        f.read_to_string(&mut text)?;
        Ok(Some(serde_json::from_str(&text)?))
    }

    /// Records a run before it starts, and opens the file for its output.
    ///
    /// # Errors
    ///
    /// The run must not start.
    pub fn start(
        &self,
        id: RootRunId,
        run: &str,
        approval: &Approval,
    ) -> Result<File, RecordError> {
        if let Some(o) = self.open_run()? {
            return Err(RecordError::Busy(o.id));
        }
        let out = open(
            &self.output(id),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        )?;
        self.set_open(&Open { id, report: None })?;
        self.append(&Line::Start {
            at: now_ms(),
            run,
            approval,
        })?;
        Ok(out)
    }

    /// Records how a run ended. The result stays open until [`Records::delivered`].
    ///
    /// # Errors
    ///
    /// Either place can't be written. Both are tried.
    pub fn end(
        &self,
        id: RootRunId,
        report: &Report,
        output_whole: bool,
        cleared: bool,
    ) -> io::Result<()> {
        let open = self.set_open(&Open {
            id,
            report: Some(report.clone()),
        });
        let log = self.append(&Line::End {
            at: now_ms(),
            id,
            report,
            output_whole,
            cleared,
        });
        open.and(log)
    }

    /// Keyholder has the result, or has said that it will never take it.
    ///
    /// # Errors
    ///
    /// The mark can't be removed, so nothing else may start.
    pub fn delivered(&self) -> io::Result<()> {
        gone_is_fine(fs::remove_file(self.open_path()))?;
        sync_dir(&self.dir)
    }

    /// Called when the helper starts, after it ended what an earlier one left running. A run with no result can't get
    /// one any more: Keyholder shows it as "result unknown" by itself. Returns a result that must still be delivered.
    ///
    /// # Errors
    ///
    /// The records can't be read or written, so nothing may start.
    pub fn recover(&self) -> io::Result<Option<Open>> {
        match self.open_run()? {
            Some(o) if o.report.is_none() => {
                self.append(&Line::Lost {
                    at: now_ms(),
                    id: o.id,
                })?;
                self.delivered()?;
                Ok(None)
            }
            o => Ok(o),
        }
    }

    /// Where a run's output is.
    #[must_use]
    pub fn output(&self, id: RootRunId) -> PathBuf {
        self.dir.join("output").join(id.to_string())
    }

    /// Removes output that is too old, and then the oldest until the rest fits.
    ///
    /// # Errors
    ///
    /// The folder can't be read or a file can't be removed.
    pub fn prune(&self) -> io::Result<()> {
        self.prune_to(SystemTime::now(), OUTPUT_BYTES)
    }

    fn prune_to(&self, now: SystemTime, most: u64) -> io::Result<()> {
        let running = self.open_run()?.map(|o| o.id.to_string());
        let mut all = Vec::new();
        for e in fs::read_dir(self.dir.join("output"))? {
            let e = e?;
            if e.file_name().to_str() == running.as_deref() {
                continue;
            }
            let m = e.metadata()?;
            all.push((m.modified()?, m.len(), e.path()));
        }
        all.sort_unstable_by_key(|(at, _, _)| std::cmp::Reverse(*at));
        let mut total = 0;
        for (at, len, path) in all {
            total += len;
            let old = now.duration_since(at).is_ok_and(|age| age > OUTPUT_AGE);
            if old || total > most {
                gone_is_fine(fs::remove_file(path))?;
            }
        }
        Ok(())
    }

    /// Whether the disk is so full that runs may soon stop: less than 5% or 512 MiB free.
    ///
    /// # Errors
    ///
    /// It can't be determined.
    pub fn low_disk(&self) -> io::Result<bool> {
        let s = rustix::fs::statvfs(&self.dir)?;
        let free = s.f_bavail.saturating_mul(s.f_frsize);
        Ok(free < LOW_BYTES || s.f_bavail < s.f_blocks / 20)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn id(n: u64) -> RootRunId {
        RootRunId::from_parts(n, [0; 10]).unwrap()
    }

    fn approval() -> Approval {
        Approval {
            passkey: "p".to_owned(),
            nonce: "00".to_owned(),
            assertion: "{}".to_owned(),
        }
    }

    fn records() -> (tempfile::TempDir, Records) {
        let d = tempfile::tempdir().unwrap();
        let r = Records::open(&d.path().join("r")).unwrap();
        (d, r)
    }

    fn lines(r: &Records) -> Vec<serde_json::Value> {
        fs::read_to_string(r.log())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap_or_default())
            .collect()
    }

    #[test]
    fn nothing_starts_until_the_last_result_is_delivered() {
        let (_d, r) = records();
        let mut out = r.start(id(1), "{\"v\":1}", &approval()).unwrap();
        out.write_all(b"secret").unwrap();
        assert!(matches!(
            r.start(id(2), "x", &approval()),
            Err(RecordError::Busy(i)) if i == id(1)
        ));
        let report = Report::not_started();
        r.end(id(1), &report, true, true).unwrap();
        assert!(r.start(id(2), "x", &approval()).is_err());
        // Opened again, as after a restart.
        let r = Records::open(&r.dir).unwrap();
        assert_eq!(r.recover().unwrap().unwrap().report, Some(report));
        r.delivered().unwrap();
        r.start(id(2), "x", &approval()).unwrap();
        let l = lines(&r);
        assert_eq!(l.len(), 3);
        assert_eq!(l[0]["what"], "start");
        assert_eq!(l[0]["run"], "{\"v\":1}");
        assert_eq!(l[1]["report"]["outcome"], "not_started");
        assert!(!fs::read_to_string(r.log()).unwrap().contains("secret"));
        // The same run never starts twice.
        r.delivered().unwrap();
        assert!(r.start(id(2), "x", &approval()).is_err());
    }

    #[test]
    fn a_run_that_was_cut_off_is_marked_lost() {
        let (_d, r) = records();
        r.start(id(1), "x", &approval()).unwrap();
        // And the log ends in the middle of a line.
        let mut f = fs::OpenOptions::new().append(true).open(r.log()).unwrap();
        f.write_all(b"{\"what\":\"sta").unwrap();
        assert_eq!(r.recover().unwrap(), None);
        let l = lines(&r);
        assert_eq!(l.len(), 3);
        assert_eq!(l[2]["what"], "lost");
        r.start(id(2), "x", &approval()).unwrap();
    }

    #[test]
    fn unreadable_or_open_records_stop_everything() {
        let (_d, r) = records();
        let p = r.open_path();
        fs::write(&p, "not json").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(r.recover().is_err());
        assert!(r.start(id(1), "x", &approval()).is_err());
        fs::remove_file(&p).unwrap();
        // A log that others can read, or that is a link.
        fs::write(r.log(), "").unwrap();
        fs::set_permissions(r.log(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(r.start(id(2), "x", &approval()).is_err());
        fs::remove_file(r.log()).unwrap();
        std::os::unix::fs::symlink("/dev/null", r.log()).unwrap();
        r.delivered().unwrap();
        assert!(r.start(id(3), "x", &approval()).is_err());
        fs::set_permissions(&r.dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Records::open(&r.dir).is_err());
    }

    #[test]
    fn the_log_keeps_its_newest_files() {
        let (_d, r) = records();
        let big = "x".repeat(usize::try_from(LOG_FILE_BYTES).unwrap() / 2);
        for n in 1..=20 {
            r.start(id(n), &format!("{n}-{big}"), &approval()).unwrap();
            r.delivered().unwrap();
        }
        assert!(r.old_log(OLD_LOGS).exists() && !r.old_log(OLD_LOGS + 1).exists());
        assert!(lines(&r)[0]["run"].as_str().unwrap().starts_with("20-"));
        let total: u64 = fs::read_dir(&r.dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("runs.log"))
            .map(|e| e.metadata().unwrap().len())
            .sum();
        assert!(total <= LOG_FILE_BYTES * u64::from(OLD_LOGS + 1));
    }

    #[test]
    fn the_oldest_output_goes_first() {
        let (_d, r) = records();
        let now = SystemTime::now();
        let day = Duration::from_secs(24 * 60 * 60);
        for (n, days) in [(1, 91), (2, 60), (3, 2), (4, 1)] {
            let mut f = r.start(id(n), "x", &approval()).unwrap();
            f.write_all(&[0; 100]).unwrap();
            f.set_modified(now - day * days).unwrap();
            r.delivered().unwrap();
        }
        let left = || -> Vec<bool> { (1..=4).map(|n| r.output(id(n)).exists()).collect() };
        r.prune_to(now, 10_000).unwrap();
        assert_eq!(left(), [false, true, true, true]);
        r.prune_to(now, 250).unwrap();
        assert_eq!(left(), [false, false, true, true]);
    }

    #[test]
    fn reports_fit_what_keyholder_takes() {
        let o = |ended| Outcome {
            ended,
            took: Duration::from_millis(1500),
            output_bytes: u64::MAX,
            output_sha256: "ab".to_owned(),
            output_whole: true,
            cleared: true,
        };
        let r = Report::from(&o(Ended::Exit(3)));
        assert_eq!((r.outcome.as_str(), r.exit_code), ("exited", Some(3)));
        assert_eq!((r.duration_ms, r.output_bytes), (1500, u32::MAX));
        assert_eq!(Report::from(&o(Ended::Signal(9))).outcome, "killed");
        let t = serde_json::to_string(&Report::from(&o(Ended::Timeout))).unwrap();
        assert!(t.contains("timed_out") && !t.contains("exit_code"));
    }
}
