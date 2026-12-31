//! Tells the owner when an AI waits for an approval: for a key, for root, for a folder, for SSH access or for a
//! delivery. The lending core writes the request and its event in one transaction, so this follows the event log.
//! A request that was refused, or answered before the next look, sends nothing.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use crate::alerts::Weight;
use crate::sealed::AlertKey;

/// How often the log is looked at.
const POLL: Duration = Duration::from_secs(2);

/// How long one alert speaks for what the same AI asks next, as long as something from before still waits. The page that
/// the alert links to shows all of it.
const QUIET_MS: i64 = 5 * 60 * 1000;

/// The title of the alert.
pub const WAITS: &str = "Keyholder: an AI waits for your approval";

/// What an event says an AI asked for.
fn words(kind: &str) -> &'static str {
    match kind {
        "request.created" => "asks for a key",
        "root.requested" => "asks to run something as root",
        "grant.requested" => "asks for a folder",
        "ssh.requested" => "asks for SSH access",
        "delivery.requested" => "asks to deliver a key to a service",
        _ => "asks for something",
    }
}

/// Follows the log from where it was when this was made.
#[derive(Debug)]
pub struct Asks {
    store: kh_store::Store,
    alert_key: Option<Arc<AlertKey>>,
    http: reqwest::Client,
    origin: String,
    seen: i64,
    /// When the owner last heard of each identity.
    told: HashMap<String, i64>,
}

/// What one identity asked for since the last look.
struct Asked {
    name: String,
    /// Something it asked for before still waits.
    more: bool,
    kinds: Vec<String>,
}

impl Asks {
    /// Starts after the newest event. `origin` is Keyholder's address, for the link.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn new(
        store: kh_store::Store,
        alert_key: Option<Arc<AlertKey>>,
        http: reqwest::Client,
        origin: String,
    ) -> sqlx::Result<Self> {
        let seen = head(&store).await?;
        Ok(Self {
            store,
            alert_key,
            http,
            origin,
            seen,
            told: HashMap::new(),
        })
    }

    /// Sends one alert for each AI that asked for something since the last call and still waits. Returns how many.
    ///
    /// # Errors
    ///
    /// A database error. The next call starts from the same place.
    pub async fn step(&mut self, now: i64) -> sqlx::Result<usize> {
        let head = head(&self.store).await?;
        if head <= self.seen {
            return Ok(0);
        }
        // A delivery that Keyholder asks for again itself, after a new value, is not an AI asking.
        let rows: Vec<(String, String, String, bool)> = sqlx::query_as(
            "WITH waiting (id, who) AS (
                 SELECT id, identity_id FROM requests WHERE state = 'pending'
                 UNION ALL SELECT id, identity_id FROM root_requests WHERE state = 'pending'
                 UNION ALL SELECT id, identity_id FROM folder_requests WHERE state = 'pending'
                 UNION ALL SELECT id, identity_id FROM ssh_requests WHERE state = 'pending'
                 UNION ALL SELECT id, identity_id FROM delivery_requests WHERE state = 'pending'),
             asked (seq, kind, who) AS (
                 SELECT e.seq, e.kind, w.who FROM waiting w JOIN events e ON e.subject = w.id
                  WHERE e.actor LIKE 'identity:%'
                    AND e.kind IN ('request.created', 'root.requested', 'grant.requested', 'ssh.requested',
                                   'delivery.requested'))
             SELECT a.who, i.name, a.kind, EXISTS (SELECT 1 FROM asked b WHERE b.who = a.who AND b.seq <= ?1)
               FROM asked a JOIN identities i ON i.id = a.who
              WHERE a.seq > ?1 AND a.seq <= ?2
              ORDER BY a.seq",
        )
        .bind(self.seen)
        .bind(head)
        .fetch_all(self.store.pool())
        .await?;
        // Moved on first, so an alert that can't be sent is not sent over and over.
        self.seen = head;
        let mut by_who: BTreeMap<String, Asked> = BTreeMap::new();
        for (who, name, kind, more) in rows {
            by_who
                .entry(who)
                .or_insert_with(|| Asked {
                    name,
                    more,
                    kinds: Vec::new(),
                })
                .kinds
                .push(kind);
        }
        self.told.retain(|_, at| now - *at < QUIET_MS);
        let mut n = 0;
        for (who, a) in by_who {
            if a.more && self.told.contains_key(&who) {
                continue;
            }
            self.told.insert(who, now);
            let what = match a.kinds.as_slice() {
                [one] => words(one).to_owned(),
                all => format!("asks for {} things", all.len()),
            };
            crate::alerts::notify_all(
                self.store.pool(),
                self.alert_key.as_deref(),
                &self.http,
                Weight::Important,
                WAITS,
                &format!(
                    "{} {what}. It gets nothing until you approve. See it: {}/requests",
                    a.name, self.origin
                ),
            )
            .await;
            n += 1;
        }
        Ok(n)
    }
}

async fn head(store: &kh_store::Store) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT coalesce(max(seq), 0) FROM events")
        .fetch_one(store.pool())
        .await
}

/// Follows the log in the background.
pub fn start(mut a: Asks) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(POLL).await;
            if let Err(e) = a.step(kh_store::now_ms()).await {
                tracing::warn!(error = %e, "could not look for requests to tell you about");
            }
        }
    });
}
