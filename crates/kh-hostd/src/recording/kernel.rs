//! The kernel's audit system, over its netlink socket: its state, its rules, and what it records.

use super::rules::Rule;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::net::netlink::{AUDIT, SocketAddrNetlink};
use rustix::net::sockopt::set_socket_recv_buffer_size_force;
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, bind, recvfrom, sendto,
    socket_with,
};
use std::io::{self, ErrorKind};
use std::os::fd::OwnedFd;
use std::time::Duration;

const ERROR: u16 = 2;
const DONE: u16 = 3;
const GET: u16 = 1000;
const ADD_RULE: u16 = 1011;
const DELETE_RULE: u16 = 1012;
const LIST_RULES: u16 = 1013;

const REQUEST: u16 = 1;
const ACKNOWLEDGE: u16 = 4;

/// A netlink message's own header.
const HEAD: usize = 16;
/// The group that every record is sent to. Joining needs `CAP_AUDIT_READ`.
const READ_LOG: u32 = 1;
/// How long the kernel may take for an answer.
const ANSWER: Duration = Duration::from_secs(5);
/// Room for records that haven't been read yet.
const ROOM: usize = 32 * 1024 * 1024;

/// The state of auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// 0 is off, 1 is on, and 2 is on with the rules locked until the next boot.
    pub enabled: u32,
    /// The audit daemon's process, or 0.
    pub daemon: u32,
    /// How many records the kernel has lost since it started, or since the count was reset.
    pub lost: u32,
}

fn open(group: u32) -> io::Result<OwnedFd> {
    let s = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(AUDIT),
    )?;
    bind(&s, &SocketAddrNetlink::new(0, group))?;
    Ok(s)
}

fn word(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)?.try_into().ok().map(u32::from_ne_bytes)
}

fn wait(s: &OwnedFd, time: Duration) -> io::Result<bool> {
    let time = Timespec {
        tv_sec: i64::try_from(time.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: time.subsec_nanos().into(),
    };
    match poll(&mut [PollFd::new(s, PollFlags::IN)], Some(&time)) {
        Err(Errno::INTR) => Ok(false),
        n => Ok(n? > 0),
    }
}

/// Receives one datagram, if the kernel itself sent it.
fn take(s: &OwnedFd, buf: &mut [u8], flags: RecvFlags) -> rustix::io::Result<Option<usize>> {
    let (n, whole, from) = recvfrom(s, &mut *buf, flags)?;
    let kernel = from
        .and_then(|a| SocketAddrNetlink::try_from(a).ok())
        .is_some_and(|a| a.pid() == 0);
    Ok((kernel && whole <= buf.len()).then_some(n))
}

/// Asks the kernel for things, one at a time.
#[derive(Debug)]
pub struct Control(OwnedFd, u32);

impl Control {
    /// Opens the socket.
    ///
    /// # Errors
    ///
    /// This kernel has no auditing, or this isn't root.
    pub fn open() -> io::Result<Self> {
        open(0).map(|s| Self(s, 0))
    }

    /// Sends a request, and gives each answer's type and contents to `each`, which says when that was the last.
    fn ask(
        &mut self,
        kind: u16,
        body: &[u8],
        flags: u16,
        mut each: impl FnMut(u16, &[u8]) -> bool,
    ) -> io::Result<()> {
        self.1 = self.1.wrapping_add(1);
        let len = u32::try_from(HEAD + body.len()).map_err(|_| ErrorKind::InvalidInput)?;
        let mut m = len.to_ne_bytes().to_vec();
        m.extend(kind.to_ne_bytes());
        m.extend((REQUEST | flags).to_ne_bytes());
        m.extend(self.1.to_ne_bytes());
        m.extend(0_u32.to_ne_bytes());
        m.extend(body);
        sendto(
            &self.0,
            &m,
            SendFlags::empty(),
            &SocketAddrNetlink::new(0, 0),
        )?;
        let mut buf = vec![0; 16 * 1024];
        let until = std::time::Instant::now() + ANSWER;
        loop {
            let left = until.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(ErrorKind::TimedOut.into());
            }
            if !wait(&self.0, left)? {
                continue;
            }
            let Some(n) = take(&self.0, &mut buf, RecvFlags::DONTWAIT)? else {
                continue;
            };
            // Answers to an earlier request that ran out of time may still come.
            let (Some(kind), true) = (
                buf.get(4..6)
                    .and_then(|b| b.try_into().ok())
                    .map(u16::from_ne_bytes),
                word(&buf, 8) == Some(self.1),
            ) else {
                continue;
            };
            let body = buf.get(HEAD..n).unwrap_or_default();
            if kind == ERROR {
                match word(body, 0).map(|w| i32::from_ne_bytes(w.to_ne_bytes())) {
                    Some(0) => {}
                    Some(e) => return Err(io::Error::from_raw_os_error(e.saturating_neg())),
                    None => return Err(ErrorKind::InvalidData.into()),
                }
            }
            if each(kind, body) {
                return Ok(());
            }
        }
    }

    /// The state of auditing.
    ///
    /// # Errors
    ///
    /// The kernel didn't say.
    pub fn status(&mut self) -> io::Result<Status> {
        let mut found = None;
        self.ask(GET, &[], 0, |kind, b| {
            if kind == GET {
                found = (|| {
                    Some(Status {
                        enabled: word(b, 4)?,
                        daemon: word(b, 12)?,
                        lost: word(b, 24)?,
                    })
                })();
            }
            kind == GET
        })?;
        found.ok_or_else(|| ErrorKind::InvalidData.into())
    }

    /// Every rule, in the order that the kernel tries them.
    ///
    /// # Errors
    ///
    /// The kernel didn't say.
    pub fn rules(&mut self) -> io::Result<Vec<Rule>> {
        let mut all = Vec::new();
        let mut whole = true;
        self.ask(LIST_RULES, &[], 0, |kind, b| {
            if kind == LIST_RULES {
                match Rule::listed(b) {
                    Some(r) => all.push(r),
                    None => whole = false,
                }
            }
            kind == DONE
        })?;
        if whole {
            Ok(all)
        } else {
            Err(ErrorKind::InvalidData.into())
        }
    }

    /// Puts a rule in front of all others.
    ///
    /// # Errors
    ///
    /// The kernel refused it, for instance because the rules are locked.
    pub fn add(&mut self, r: &Rule) -> io::Result<()> {
        self.ask(ADD_RULE, &r.in_front(), ACKNOWLEDGE, |k, _| k == ERROR)
    }

    /// Removes a rule.
    ///
    /// # Errors
    ///
    /// As [`Control::add`].
    pub fn delete(&mut self, r: &Rule) -> io::Result<()> {
        self.ask(DELETE_RULE, r.bytes(), ACKNOWLEDGE, |k, _| k == ERROR)
    }
}

/// What came next.
#[derive(Debug, PartialEq, Eq)]
pub enum Heard<'a> {
    /// A record: its type and text.
    Record(u16, &'a [u8]),
    /// Records came faster than they were read, and some are gone.
    Lost,
    /// Nothing for now.
    Quiet,
}

/// Reads every record beside the audit daemon.
#[derive(Debug)]
pub struct Listener {
    socket: OwnedFd,
    buf: Vec<u8>,
}

impl Listener {
    /// Starts listening.
    ///
    /// # Errors
    ///
    /// As [`Control::open`].
    pub fn open() -> io::Result<Self> {
        let socket = open(READ_LOG)?;
        set_socket_recv_buffer_size_force(&socket, ROOM)?;
        Ok(Self {
            socket,
            buf: vec![0; 64 * 1024],
        })
    }

    /// The next record, or [`Heard::Quiet`] after `time`.
    ///
    /// # Errors
    ///
    /// The socket doesn't work any more.
    pub fn next(&mut self, time: Duration) -> io::Result<Heard<'_>> {
        let got = match take(&self.socket, &mut self.buf, RecvFlags::DONTWAIT) {
            Err(Errno::AGAIN) => {
                if !wait(&self.socket, time)? {
                    return Ok(Heard::Quiet);
                }
                take(&self.socket, &mut self.buf, RecvFlags::DONTWAIT)
            }
            r => r,
        };
        match got {
            Ok(Some(n)) if n >= HEAD => {
                let kind = u16::from_ne_bytes([self.buf[4], self.buf[5]]);
                Ok(Heard::Record(kind, &self.buf[HEAD..n]))
            }
            Ok(_) | Err(Errno::AGAIN | Errno::INTR) => Ok(Heard::Quiet),
            Err(Errno::NOBUFS) => Ok(Heard::Lost),
            Err(e) => Err(e.into()),
        }
    }
}
