//! The root process's side of the network process: starts it without root, and matches answers to calls.

use crate::records;
use crate::service::Net;
use crate::wire::{Call, Connect, MAX_NET_BYTES, Numbered, Reply};
use kh_core::root::talk::{receive, send};
use rustix::fs::OFlags;
use std::collections::HashMap;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// The longest any call may take: Keyholder holds a waiting one for 25 seconds.
const CALL_TIME: Duration = Duration::from_secs(40);

type Waiting = Arc<Mutex<Option<HashMap<u64, Sender<Reply>>>>>;

/// Where to read which Keyholder to talk to.
#[derive(Debug, Clone)]
pub enum Source {
    /// This one.
    Given(Connect),
    /// The one in this file. It is read for each call, so that adding the machine again needs no restart.
    File(PathBuf),
}

impl Source {
    fn read(&self) -> io::Result<Connect> {
        match self {
            Self::Given(c) => Ok(c.clone()),
            Self::File(p) => Ok(serde_json::from_reader(records::open(p, OFlags::RDONLY)?)?),
        }
    }
}

/// The network process.
#[derive(Debug)]
pub struct NetProcess {
    program: PathBuf,
    ids: Option<(u32, u32)>,
    connect: Source,
    link: Mutex<Option<Link>>,
}

#[derive(Debug)]
struct Link {
    connect: Connect,
    child: Child,
    to: UnixStream,
    /// `None` once the process is gone.
    waiting: Waiting,
    next: u64,
}

impl Drop for Link {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Link {
    fn new(p: &NetProcess, connect: Connect) -> io::Result<Self> {
        let (mut to, theirs) = UnixStream::pair()?;
        let mut c = Command::new(&p.program);
        c.env_clear()
            .current_dir("/")
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null());
        if let Some((uid, gid)) = p.ids {
            // Setting the uid as root also drops every other group.
            c.uid(uid).gid(gid);
        }
        let child = c.spawn()?;
        // `c` holds the other end, which must close with the process.
        drop(c);
        let waiting: Waiting = Arc::new(Mutex::new(Some(HashMap::new())));
        let mut from = to.try_clone()?;
        let answers = waiting.clone();
        to.set_write_timeout(Some(Duration::from_secs(5)))?;
        send(&mut to, &connect, MAX_NET_BYTES)?;
        std::thread::Builder::new().spawn(move || {
            while let Ok(m) = receive::<Numbered<Reply>>(&mut from, MAX_NET_BYTES) {
                let to = locked(&answers).as_mut().and_then(|w| w.remove(&m.n));
                if let Some(to) = to {
                    let _ = to.send(m.body);
                }
            }
            // Dropping the senders ends every wait at once.
            locked(&answers).take();
        })?;
        Ok(Self {
            connect,
            child,
            to,
            waiting,
            next: 0,
        })
    }
}

impl NetProcess {
    /// Will start `program` as `ids` (uid and gid), or as the caller for `None`, when it is first needed.
    #[must_use]
    pub const fn new(program: PathBuf, ids: Option<(u32, u32)>, connect: Source) -> Self {
        Self {
            program,
            ids,
            connect,
            link: Mutex::new(None),
        }
    }

    fn try_call(&self, body: Call) -> io::Result<Reply> {
        let (tx, rx) = channel();
        let connect = self.connect.read()?;
        let waiting = {
            let mut link = locked(&self.link);
            // It died, or it talks to the wrong place. One new process for this call; if that dies too, the call fails.
            link.take_if(|l| l.connect != connect || locked(&l.waiting).is_none());
            if link.is_none() {
                *link = Some(Link::new(self, connect)?);
            }
            let l = link.as_mut().ok_or(io::ErrorKind::NotConnected)?;
            l.next += 1;
            let n = l.next;
            locked(&l.waiting)
                .as_mut()
                .ok_or(io::ErrorKind::BrokenPipe)?
                .insert(n, tx);
            if let Err(e) = send(&mut l.to, &Numbered { n, body }, MAX_NET_BYTES) {
                // Half a message may be on its way, so this process is of no more use.
                *link = None;
                return Err(e);
            }
            l.waiting.clone()
        };
        let r = rx.recv_timeout(CALL_TIME);
        if matches!(r, Err(RecvTimeoutError::Timeout)) {
            // It ends each call sooner by itself, so it is stuck. The next call gets a new process.
            locked(&self.link).take_if(|l| Arc::ptr_eq(&l.waiting, &waiting));
        }
        r.map_err(|_| io::ErrorKind::TimedOut.into())
    }
}

impl Net for NetProcess {
    fn call(&self, call: Call) -> Reply {
        self.try_call(call).unwrap_or(Reply::Unreachable)
    }
}
