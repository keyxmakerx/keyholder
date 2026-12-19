//! `kh wait`: hold until a request is decided.
//!
//! Each call asks the server to hold for up to 30 seconds (`?wait=30`). A
//! call that comes back early while the request is still pending is followed
//! by a pause, so a server that does not hold is not hammered. `429` answers
//! are honoured with their `Retry-After`; a dropped connection is retried
//! with backoff, because reading a request's state spends nothing.

use std::time::{Duration, Instant};

use kh_core::{RequestId, RequestState};
use serde_json::Value;

use crate::Error;
use crate::api::{Api, CallError, RequestBrief};
use crate::output;

/// How waiting ended.
#[derive(Debug)]
pub enum Waited {
    /// The request was decided.
    Decided(RequestBrief, Value),
    /// The time ran out while it was still pending.
    StillPending(RequestBrief, Value),
}

/// Waits for a request to be decided, for at most `timeout`.
///
/// # Errors
/// Any refusal, or a transport failure that persists.
pub fn wait(
    api: &Api,
    id: RequestId,
    timeout: Duration,
    min_interval: Duration,
) -> Result<Waited, Error> {
    let deadline = Instant::now() + timeout;
    let mut failures = 0u32;
    let mut last: Option<(RequestBrief, Value)> = None;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let hold = u32::try_from(left.as_secs().min(30)).unwrap_or(30);
        let started = Instant::now();
        match api.get_request(id, hold) {
            Ok((brief, v)) => {
                failures = 0;
                if brief.state != RequestState::Pending {
                    return Ok(Waited::Decided(brief, v));
                }
                last = Some((brief, v));
                let spent = started.elapsed();
                if spent < min_interval {
                    sleep_until(deadline, min_interval - spent);
                }
            }
            Err(CallError::Refused(r, Some(after))) if r.status == 429 => {
                output::note(&format!("kh: rate limited; waiting {}s", after.as_secs()));
                sleep_until(deadline, after);
            }
            Err(CallError::Refused(r, _)) => return Err(Error::Refused(r)),
            Err(CallError::Other(Error::Transport(m))) => {
                failures += 1;
                if failures > 5 {
                    return Err(Error::Transport(m));
                }
                sleep_until(deadline, Duration::from_secs(2u64.pow(failures).min(30)));
            }
            Err(CallError::Other(e)) => return Err(e),
        }
        if Instant::now() >= deadline {
            return match last {
                Some((b, v)) => Ok(Waited::StillPending(b, v)),
                None => Err(Error::Transport(
                    "could not read the request before the wait ran out".into(),
                )),
            };
        }
    }
}

fn sleep_until(deadline: Instant, d: Duration) {
    let left = deadline.saturating_duration_since(Instant::now());
    std::thread::sleep(d.min(left));
}
