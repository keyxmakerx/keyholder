//! Whether a machine records what the AIs' accounts do there. Decision 0005.

use kh_core::activity::{REPORT_COUNTS_MS, Recording};
use kh_core::id::HostId;
use sqlx::sqlite::SqliteConnection;

/// What Keyholder knows about recording on a machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    /// The machine said lately that it works.
    Yes {
        /// Since when, in Unix milliseconds.
        since: i64,
    },
    /// The machine said that it doesn't.
    No {
        /// Why.
        why: Recording,
        /// Since when, in Unix milliseconds.
        since: i64,
    },
    /// The machine has said nothing for too long, or never.
    Unknown {
        /// When it last did, in Unix milliseconds.
        last: Option<i64>,
    },
}

impl Recorded {
    /// From what is stored about a machine: the state, since when, and when that was said.
    #[must_use]
    pub fn of(stored: Option<(&str, i64, i64)>, now: i64) -> Self {
        match stored {
            None => Self::Unknown { last: None },
            Some((_, _, said)) if now - said > REPORT_COUNTS_MS => {
                Self::Unknown { last: Some(said) }
            }
            Some((state, since, _)) => {
                match Recording::parse(state).unwrap_or(Recording::Unclear) {
                    Recording::On => Self::Yes { since },
                    why => Self::No { why, since },
                }
            }
        }
    }
}

/// Whether what the accounts on a machine do is recorded. Nothing may start or be lent there unless this is
/// [`Recorded::Yes`]. The machine checks it again itself.
///
/// # Errors
///
/// A database error.
pub async fn recorded(
    conn: &mut SqliteConnection,
    host: HostId,
    now: i64,
) -> Result<Recorded, sqlx::Error> {
    let r: Option<(String, i64, i64)> =
        sqlx::query_as("SELECT state, since, reported_at FROM host_recording WHERE host_id = ?")
            .bind(host.to_string())
            .fetch_optional(conn)
            .await?;
    Ok(Recorded::of(
        r.as_ref()
            .map(|(s, since, said)| (s.as_str(), *since, *said)),
        now,
    ))
}
