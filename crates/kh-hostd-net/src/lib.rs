//! The part of the root helper that talks to Keyholder. It runs without root, holds the machine's token and does
//! all of the TLS, HTTP and JSON work. A break-in here is worth no more than one at Keyholder: the root process
//! checks everything that comes from it.

mod ca;
mod http;

use http::Keyholder;
use kh_core::root::talk::{receive, send};
use kh_hostd::wire::{Call, Connect, MAX_NET_BYTES, Numbered, Reply};
use std::io;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// How many calls may be under way at once.
const MOST_CALLS: usize = 64;

/// Answers the root process's calls until it goes away.
///
/// # Errors
///
/// The first message isn't a usable address, or the other side sent something out of form.
pub fn serve(mut from: UnixStream) -> io::Result<()> {
    let connect: Connect = receive(&mut from, MAX_NET_BYTES)?;
    let keyholder = Arc::new(Keyholder::new(connect)?);
    let to = Arc::new(Mutex::new(from.try_clone()?));
    let busy = Arc::new(AtomicUsize::new(0));
    loop {
        let m: Numbered<Call> = match receive(&mut from, MAX_NET_BYTES) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            m => m?,
        };
        let (keyholder, to, busy) = (keyholder.clone(), to.clone(), busy.clone());
        let full = busy.fetch_add(1, Ordering::SeqCst) >= MOST_CALLS;
        std::thread::Builder::new().spawn(move || {
            let body = if full {
                Reply::Unreachable
            } else {
                keyholder.call(m.body)
            };
            busy.fetch_sub(1, Ordering::SeqCst);
            let mut to = to.lock().unwrap_or_else(PoisonError::into_inner);
            let answer = Numbered { n: m.n, body };
            if let Err(e) = send(&mut *to, &answer, MAX_NET_BYTES)
                && e.kind() == io::ErrorKind::InvalidInput
            {
                // Too long to pass on.
                let body = Reply::Unreachable;
                let _ = send(&mut *to, &Numbered { n: m.n, body }, MAX_NET_BYTES);
            }
        })?;
    }
}
