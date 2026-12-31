//! Tells the owner when an AI is paused: by Keyholder itself, because it asked for a decoy key, asked too often or was
//! declined too many times in a row, or by a person on its page. The lending core writes the pause and its event in one
//! transaction, so this follows the event log and never tells of a pause that did not happen. "Shut it all down" pauses
//! every AI at once and sends nothing for each.

use std::sync::Arc;
use std::time::Duration;

use crate::sealed::AlertKey;

/// How often the log is looked at.
const POLL: Duration = Duration::from_secs(2);

/// The title of an alert for a decoy.
pub const DECOY: &str = "Keyholder: an AI asked for a decoy key";
/// The title of an alert for any other pause.
pub const PAUSED: &str = "Keyholder: an AI was paused";

const NEXT: &str =
    "It stays paused until you resume it with your passkey, on its page under Identities.";

/// An event's number and kind, the identity's and the key's names, the pause's reason, and the person who paused it.
type Row = (
    i64,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// Follows the log from where it was when this was made.
#[derive(Debug)]
pub struct Pauses {
    store: kh_store::Store,
    alert_key: Option<Arc<AlertKey>>,
    http: reqwest::Client,
    seen: i64,
}

impl Pauses {
    /// Starts after the newest event.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn new(
        store: kh_store::Store,
        alert_key: Option<Arc<AlertKey>>,
        http: reqwest::Client,
    ) -> sqlx::Result<Self> {
        let seen = sqlx::query_scalar("SELECT coalesce(max(seq), 0) FROM events")
            .fetch_one(store.pool())
            .await?;
        Ok(Self {
            store,
            alert_key,
            http,
            seen,
        })
    }

    /// Sends an alert for each pause since the last call, and says how many there were.
    ///
    /// # Errors
    ///
    /// A database error. The next call starts from the same place.
    pub async fn step(&mut self) -> sqlx::Result<usize> {
        // Every trip pauses too, so the pause it causes is left out.
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT e.seq, e.kind, i.name, k.name, json_extract(e.data, '$.reason'), p.display_name
                 FROM events e
                 LEFT JOIN identities i ON i.id = e.subject
                 LEFT JOIN persons p ON e.actor = 'person:' || p.id
                 LEFT JOIN keys k ON k.id = json_extract(e.data, '$.key')
                 WHERE e.seq > ?
                   AND (e.kind = 'canary.tripped'
                        OR (e.kind = 'identity.paused' AND e.actor = ?
                            AND json_extract(e.data, '$.reason') <> ?)
                        OR (e.kind = 'identity.paused' AND json_extract(e.data, '$.reason') = ?))
                 ORDER BY e.seq",
        )
        .bind(self.seen)
        .bind(kh_core::event::Actor::System.to_string())
        .bind(kh_lend::CANARY_PAUSE)
        .bind(kh_lend::OWNER_PAUSE)
        .fetch_all(self.store.pool())
        .await?;
        let n = rows.len();
        for (seq, kind, who, key, reason, person) in rows {
            let who = who.unwrap_or_else(|| "An AI".into());
            let (title, message) = if kind == "canary.tripped" {
                let key = key.unwrap_or_else(|| "a decoy key".into());
                (
                    DECOY,
                    format!(
                        "{who} asked for {key}, a decoy that nothing should ask for. Keyholder paused it and is \
                         taking back everything it had. Look at what it was doing. {NEXT}"
                    ),
                )
            } else if reason.as_deref() == Some(kh_lend::OWNER_PAUSE) {
                let person = person.unwrap_or_else(|| "Someone".into());
                (
                    PAUSED,
                    format!("{person} paused {who} and took back everything it had. {NEXT}"),
                )
            } else {
                let reason = reason.unwrap_or_default();
                (PAUSED, format!("Keyholder paused {who}: {reason}. {NEXT}"))
            };
            // Moved on first, so an alert that can't be sent is not sent over and over.
            self.seen = seq;
            crate::alerts::notify_all(
                self.store.pool(),
                self.alert_key.as_deref(),
                &self.http,
                crate::alerts::Weight::Important,
                title,
                &message,
            )
            .await;
        }
        Ok(n)
    }
}

/// Follows the log in the background.
pub fn start(mut p: Pauses) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(POLL).await;
            if let Err(e) = p.step().await {
                tracing::warn!(error = %e, "could not look for paused identities to tell you about");
            }
        }
    });
}
