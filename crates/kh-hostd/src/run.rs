//! Running a checked program in a cgroup of its own.

use crate::program::{Program, hex};
use crate::service::random;
use crate::start;
use kh_core::root::RunDoc;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::OFlags;
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// How much output is kept on the machine.
pub const MAX_OUTPUT_BYTES: u64 = 10 * 1024 * 1024;
/// How long the start may take, and how long the cgroup may take to empty after it was ended.
const SETTLE: Duration = Duration::from_secs(10);

/// How a program ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// By itself, with this code.
    Exit(i32),
    /// By a signal.
    Signal(i32),
    /// The helper ended it at the timeout.
    Timeout,
}

/// What is known after a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// How it ended.
    pub ended: Ended,
    /// How long it took.
    pub took: Duration,
    /// How much it printed, all of it.
    pub output_bytes: u64,
    /// SHA-256 of all it printed, in hex.
    pub output_sha256: String,
    /// Whether the kept copy holds all of it.
    pub output_whole: bool,
    /// Whether everything it started is gone.
    pub cleared: bool,
}

/// Why a program didn't run.
#[derive(Debug, thiserror::Error)]
pub enum RunFailed {
    /// The program isn't the one in the run document.
    #[error("the program has changed since the run was approved")]
    Changed,
    /// There is no cgroup v2 that can end everything in it.
    #[error("this machine has no cgroup v2 with cgroup.kill, which needs Linux 5.14")]
    NoCgroup,
    /// A step of the start failed: the program did not run.
    #[error("the program could not be started ({0})")]
    Start(String),
    /// The machine refused something. The program may have started.
    #[error("the machine refused: {0}")]
    Io(#[from] io::Error),
}

/// Where runs get their cgroups, and which program does the first step.
#[derive(Debug, Clone)]
pub struct Runner {
    /// A cgroup v2 folder that belongs to the helper alone.
    pub cgroups: PathBuf,
    /// The helper's own program file.
    pub starter: PathBuf,
}

/// A run's cgroup. Everything in it is ended when this goes away.
#[derive(Debug)]
struct Cgroup(PathBuf);

impl Cgroup {
    fn new(base: &Path, name: &str) -> Result<Self, RunFailed> {
        let dir = base.join(name);
        std::fs::create_dir(&dir)?;
        if !dir.join("cgroup.kill").exists() {
            let _ = std::fs::remove_dir(&dir);
            return Err(RunFailed::NoCgroup);
        }
        Ok(Self(dir))
    }

    fn is_empty(&self) -> bool {
        std::fs::read_to_string(self.0.join("cgroup.events"))
            .is_ok_and(|t| t.lines().any(|l| l == "populated 0"))
    }

    /// Ends everything in it, and says whether that worked.
    fn end(&self) -> bool {
        let until = Instant::now() + SETTLE;
        loop {
            if self.is_empty() {
                return true;
            }
            if std::fs::write(self.0.join("cgroup.kill"), "1").is_err() || Instant::now() > until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// One of the helper's own test programs, running as another account. It and all that it started are ended when this
/// goes away.
#[derive(Debug)]
pub struct Brief {
    child: Child,
    // Goes last.
    _cgroup: Cgroup,
}

impl Brief {
    /// How it ended, or `None` if it runs or stands still at that time.
    ///
    /// # Errors
    ///
    /// The machine can't say.
    pub fn wait(&mut self, until: Instant) -> io::Result<Option<ExitStatus>> {
        loop {
            let ended = self.child.try_wait()?;
            if ended.is_some() || Instant::now() >= until {
                return Ok(ended);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

impl Drop for Brief {
    fn drop(&mut self) {
        // It may not have reached its cgroup.
        let _ = self.child.kill();
        let _ = self.wait(Instant::now() + Duration::from_secs(1));
    }
}

/// Removes a cgroup and any the program made inside it, deepest first.
fn remove_tree(dir: &Path) {
    if let Ok(all) = std::fs::read_dir(dir) {
        for e in all.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                remove_tree(&e.path());
            }
        }
    }
    let _ = std::fs::remove_dir(dir);
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        self.end();
        remove_tree(&self.0);
    }
}

/// Copies output to the kept file up to its limit, and hashes all of it.
struct Output<'a> {
    keep: &'a mut File,
    kept: u64,
    total: u64,
    whole: bool,
    hash: Sha256,
}

impl Output<'_> {
    fn take(&mut self, bytes: &[u8]) {
        self.total += bytes.len() as u64;
        self.hash.update(bytes);
        let room = usize::try_from(MAX_OUTPUT_BYTES - self.kept).unwrap_or(usize::MAX);
        let part = &bytes[..bytes.len().min(room)];
        // A full disk must not stop a program halfway, so a copy that fails is only marked as not whole.
        if self.whole && self.keep.write_all(part).is_err() {
            self.whole = false;
        }
        if part.len() < bytes.len() {
            self.whole = false;
        }
        self.kept += part.len() as u64;
    }

    /// Reads what is there now. False once every writer is gone.
    fn drain(&mut self, from: &mut impl Read, until: Instant) -> io::Result<bool> {
        let mut buf = [0; 64 * 1024];
        loop {
            match from.read(&mut buf) {
                Ok(0) => return Ok(false),
                Ok(n) => self.take(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(true),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
            if Instant::now() > until {
                return Ok(true);
            }
        }
    }
}

fn wait_for(fds: &mut [PollFd<'_>], until: Instant) -> io::Result<()> {
    let left = until.saturating_duration_since(Instant::now());
    let left = Timespec::try_from(left).map_err(|_| ErrorKind::InvalidInput)?;
    match poll(fds, Some(&left)) {
        Ok(_) | Err(rustix::io::Errno::INTR) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Reads the starter's pipe to its end: nothing means that the program is running.
fn started(from: &mut (impl Read + std::os::fd::AsFd)) -> Result<(), RunFailed> {
    let until = Instant::now() + SETTLE;
    let mut said = Vec::new();
    loop {
        wait_for(&mut [PollFd::new(&*from, PollFlags::IN)], until)?;
        let mut buf = [0; 64];
        match from.read(&mut buf) {
            Ok(0) if said.is_empty() => return Ok(()),
            Ok(0) => break,
            Ok(n) => said.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
            Err(e) => return Err(e.into()),
        }
        if Instant::now() > until || said.len() > 64 {
            said = b"no answer".to_vec();
            break;
        }
    }
    Err(RunFailed::Start(
        String::from_utf8_lossy(&said).into_owned(),
    ))
}

/// The folder for this service's own cgroups, inside the one that it runs in.
fn own_cgroups() -> io::Result<PathBuf> {
    let none = || io::Error::new(ErrorKind::Unsupported, "this machine has no cgroup v2");
    // Someone's own file system may be at a place whose name is no text.
    let mounts = std::fs::read("/proc/self/mounts")?;
    let mounts = String::from_utf8_lossy(&mounts);
    let base = mounts
        .lines()
        .map(|l| l.split(' ').collect::<Vec<_>>())
        .find(|f| f.get(2) == Some(&"cgroup2"))
        .and_then(|f| f.get(1).map(PathBuf::from))
        .ok_or_else(none)?;
    let mine = std::fs::read_to_string("/proc/self/cgroup")?;
    let mine = mine
        .lines()
        .find_map(|l| l.strip_prefix("0::/"))
        .filter(|p| !p.split('/').any(|c| c == ".."))
        .ok_or_else(none)?;
    Ok(base.join(mine).join("kh-runs"))
}

impl Runner {
    /// The runner of this process, once it is known that runs can be ended here.
    ///
    /// # Errors
    ///
    /// This machine has no cgroup v2, or a Linux before 5.14.
    pub fn here() -> Result<Self, RunFailed> {
        let r = Self {
            cgroups: own_cgroups()?,
            // This very program, even after an update has put another in its place.
            starter: format!("/proc/{}/exe", std::process::id()).into(),
        };
        std::fs::create_dir_all(&r.cgroups)?;
        Cgroup::new(&r.cgroups, &format!("check-{}", std::process::id()))?;
        Ok(r)
    }

    /// Ends whatever an earlier helper left running.
    ///
    /// # Errors
    ///
    /// Something is still running, so nothing else may start.
    pub fn clear(&self) -> io::Result<()> {
        for e in std::fs::read_dir(&self.cgroups)? {
            let e = e?;
            if e.file_type()?.is_dir() {
                let old = Cgroup(e.path());
                if !old.end() {
                    return Err(io::Error::other("an earlier run can't be ended"));
                }
            }
        }
        Ok(())
    }

    /// Starts one of the helper's own tests as another account, without waiting for it. It gets no way to write
    /// into the helper's log, since the account can do with it what it wants.
    ///
    /// # Errors
    ///
    /// It can't be started. If only the last step fails, it ends with 127.
    pub fn brief(
        &self,
        (uid, gid): (u32, u32),
        program: &Path,
        args: &[&str],
    ) -> Result<Brief, RunFailed> {
        let cgroup = Cgroup::new(&self.cgroups, &format!("test-{}", hex(&random::<8>()?)))?;
        let child = Command::new(&self.starter)
            .arg(start::TEST)
            .arg(&cgroup.0)
            .args([uid.to_string(), gid.to_string()])
            .arg(program)
            .args(args)
            .current_dir("/")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Brief {
            child,
            _cgroup: cgroup,
        })
    }

    /// Runs the program in `doc`, from the file in `program`, and keeps its output in `keep`.
    ///
    /// The caller has checked the approval, recorded the start and marked the run as spent.
    ///
    /// # Errors
    ///
    /// Returns why it didn't run, or what went wrong around it. Whatever the program started is ended either way.
    pub fn run(
        &self,
        doc: &RunDoc,
        program: &Program,
        keep: &mut File,
    ) -> Result<Outcome, RunFailed> {
        if program.fact != doc.program {
            return Err(RunFailed::Changed);
        }
        let cgroup = Cgroup::new(&self.cgroups, &format!("run-{}", doc.id))?;
        let (mut out, out_w) = io::pipe()?;
        let (mut told, told_w) = io::pipe()?;
        for fd in [&out, &told] {
            rustix::fs::fcntl_setfl(fd, OFlags::NONBLOCK).map_err(io::Error::from)?;
        }
        // The helper's own file handle, by its process id: a script's interpreter can open that too.
        let handle = format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            program.file().as_raw_fd()
        );
        let begun = Instant::now();
        let mut child = {
            let mut c = Command::new(&self.starter);
            c.arg(start::WORD)
                .arg(&cgroup.0)
                .arg(doc.uid.to_string())
                .args([&doc.dir, &handle, &doc.program.asked])
                .args(&doc.args)
                .env_clear()
                .envs(&doc.env)
                .stdin(Stdio::from(told_w))
                .stdout(Stdio::from(out_w.try_clone()?))
                .stderr(Stdio::from(out_w));
            // `c` holds the write ends, so it must go before the pipes can end.
            c.spawn()?
        };
        let result = follow(&cgroup, &mut child, &mut told, &mut out, keep, doc, begun);
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        result
    }
}

fn follow(
    cgroup: &Cgroup,
    child: &mut Child,
    told: &mut io::PipeReader,
    out: &mut io::PipeReader,
    keep: &mut File,
    doc: &RunDoc,
    begun: Instant,
) -> Result<Outcome, RunFailed> {
    started(told)?;
    let pid = i32::try_from(child.id())
        .ok()
        .and_then(Pid::from_raw)
        .ok_or_else(|| io::Error::from(ErrorKind::InvalidData))?;
    let pidfd = pidfd_open(pid, PidfdFlags::empty()).map_err(io::Error::from)?;
    let until = begun + Duration::from_secs(u64::from(doc.timeout_secs));
    let mut output = Output {
        keep,
        kept: 0,
        total: 0,
        whole: true,
        hash: Sha256::new(),
    };
    let mut open = true;
    let mut status = child.try_wait()?;
    while status.is_none() && Instant::now() < until {
        let mut fds = vec![PollFd::new(&pidfd, PollFlags::IN)];
        if open {
            fds.push(PollFd::new(&*out, PollFlags::IN));
        }
        wait_for(&mut fds, until)?;
        if open {
            open = output.drain(out, until)?;
        }
        status = child.try_wait()?;
    }
    let took = begun.elapsed();
    let ended = match status {
        Some(s) => s
            .code()
            .map(Ended::Exit)
            .or_else(|| s.signal().map(Ended::Signal))
            .ok_or_else(|| io::Error::from(ErrorKind::InvalidData))?,
        None => Ended::Timeout,
    };
    let cleared = cgroup.end();
    if status.is_none() {
        // Not in the cgroup any more, if it moved itself out.
        let _ = child.kill();
        child.wait()?;
    }
    // Something that left the cgroup could hold the pipe open, so take what is there and stop.
    if open {
        output.drain(out, Instant::now() + Duration::from_secs(1))?;
    }
    if output.keep.sync_all().is_err() {
        output.whole = false;
    }
    Ok(Outcome {
        ended,
        took,
        output_bytes: output.total,
        output_sha256: hex(&output.hash.finalize()),
        output_whole: output.whole,
        cleared,
    })
}
