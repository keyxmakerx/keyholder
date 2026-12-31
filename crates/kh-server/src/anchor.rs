//! Keyholder's side of the outside copy of its event log: sends the head to `keyholder anchor-log` on another machine,
//! and checks the log against what comes back.
//!
//! The check runs at start, before anything is lent, and once a day. A log that is broken, shorter than the outside copy
//! or different from it halts lending until a person accepts the difference with a passkey (`anchor.ack`). Accepting starts a
//! new run of anchors; the outside copy keeps the old run, and every later check demands the passkey's record of it.
//!
//! An outside copy that cannot be reached alerts and does not halt: a network fault must not stop lending. The check is
//! then made as soon as it answers.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use kh_core::event::{Anchor, ChainError, Head};
use kh_store::StoreError;
use reqwest::{Method, StatusCode};
use serde_json::json;
use sqlx::SqliteConnection;
use url::Url;

use crate::anchor_wire::{Key, MAC, NONCE, PATH, Page, Row, Send, Side};
use crate::events::{Actor, Store, ev};

/// How often the head is sent, when it moved.
pub const SEND_EVERY: Duration = Duration::from_secs(60);
/// How often the whole log is checked while Keyholder runs.
const CHECK_EVERY: Duration = Duration::from_secs(24 * 3600);
/// How long the outside copy may be away before an alert.
const AWAY_MS: i64 = 15 * 60 * 1000;
/// The channel name in `event_anchors`.
const CHANNEL: &str = "anchor-log";

/// Where the outside copy is.
#[derive(Debug, Clone)]
pub struct AnchorConfig {
    /// Its address, such as `http://10.0.0.9:8099`.
    pub url: Url,
    /// The key it shares with Keyholder.
    pub key_file: PathBuf,
}

/// Asks the outside copy.
#[derive(Debug, Clone)]
pub struct Client {
    url: Url,
    key: Key,
    http: reqwest::Client,
}

/// What became of an anchor that was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sent {
    /// It is kept.
    Kept,
    /// It does not go on from what is kept there.
    Conflict,
}

impl Client {
    /// A client for `cfg`.
    ///
    /// # Errors
    ///
    /// The key file cannot be used.
    pub fn new(cfg: &AnchorConfig, http: reqwest::Client) -> anyhow::Result<Self> {
        Ok(Self {
            url: cfg.url.clone(),
            key: Key::from_file(&cfg.key_file)?,
            http,
        })
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> anyhow::Result<(StatusCode, Vec<u8>)> {
        let nonce = hex::encode(crate::util::random_bytes::<16>());
        let mac = self
            .key
            .sign(Side::Ask(method.as_str(), path), &nonce, &body);
        let resp = self
            .http
            .request(method, self.url.join(path)?)
            .header(NONCE, &nonce)
            .header(MAC, mac)
            .body(body)
            .send()
            .await
            .map_err(|e| e.without_url())?;
        let status = resp.status();
        if status == StatusCode::UNAUTHORIZED {
            bail!("it refused the shared key");
        }
        let mac = resp
            .headers()
            .get(MAC)
            .and_then(|m| m.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let body = resp.bytes().await.map_err(|e| e.without_url())?.to_vec();
        if !self
            .key
            .check(Side::Answer(status.as_u16()), &nonce, &body, &mac)
        {
            bail!("its answer was not signed with the shared key");
        }
        Ok((status, body))
    }

    /// Every anchor it keeps, oldest first.
    ///
    /// # Errors
    ///
    /// It cannot be reached, or its answer makes no sense.
    pub async fn fetch(&self) -> anyhow::Result<Vec<Row>> {
        let mut rows: Vec<Row> = Vec::new();
        loop {
            let after = rows.last().map_or(0, |r| r.n);
            let (status, body) = self
                .call(Method::GET, &format!("{PATH}?after={after}"), Vec::new())
                .await?;
            if status != StatusCode::OK {
                bail!("it answered {status}");
            }
            let page: Page = serde_json::from_slice(&body).context("its answer is unreadable")?;
            if page.rows.first().is_some_and(|r| r.n != after + 1)
                || page.rows.windows(2).any(|w| w[1].n != w[0].n + 1)
                || (page.more && page.rows.is_empty())
            {
                bail!("its anchors are out of order");
            }
            rows.extend(page.rows);
            if !page.more {
                return Ok(rows);
            }
        }
    }

    /// Sends an anchor.
    ///
    /// # Errors
    ///
    /// It cannot be reached, or did not write the anchor down.
    pub async fn send(&self, s: &Send) -> anyhow::Result<Sent> {
        let (status, _) = self
            .call(Method::POST, PATH, serde_json::to_vec(s)?)
            .await?;
        match status {
            StatusCode::OK => Ok(Sent::Kept),
            StatusCode::CONFLICT => Ok(Sent::Conflict),
            s => bail!("it answered {s}"),
        }
    }
}

/// The anchors this log must still match: when a later run says that earlier ones hold only up to an event, what
/// they say after it no longer counts.
fn binding(rows: &[Row]) -> Vec<&Row> {
    let mut keep: Vec<&Row> = Vec::new();
    for r in rows {
        if let Some(from) = r.from {
            keep.retain(|k| k.seq <= from);
        }
        keep.push(r);
    }
    keep
}

/// What does not match, and what accepting it means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    /// In words.
    pub what: String,
    /// The newest event on which this log and the outside copy agree, or 0.
    pub agrees_to: i64,
    /// The run of anchors that accepting it starts.
    pub next_epoch: i64,
}

/// Checks the whole log, its links and the outside copy's anchors. The inner result is what does not match.
///
/// # Errors
///
/// The database cannot be read.
pub async fn compare(store: &Store, rows: &[Row]) -> Result<Result<Head, Mismatch>, StoreError> {
    let (epoch, from): (i64, i64) =
        sqlx::query_as("SELECT epoch, from_seq FROM anchor_state WHERE id = 1")
            .fetch_one(store.pool())
            .await?;
    let mut all = rows.to_vec();
    if rows.last().is_some_and(|r| r.epoch < epoch) {
        // A person started a new run and the outside copy has not heard of it yet. It counts as if it had, and needs the
        // same approval in the log.
        let head = store.head().await?;
        all.push(Row {
            n: 0,
            epoch,
            from: Some(from),
            seq: head.seq,
            hash: head.hash,
            at_ms: 0,
        });
    }
    let rows_binding = binding(&all);
    let anchors: Vec<Anchor> = rows_binding
        .iter()
        .map(|r| Anchor {
            seq: r.seq,
            hash: r.hash,
        })
        .collect();
    let what = match store.verify(&anchors).await {
        Ok(head) => match unrecorded_run(store, &rows_binding).await? {
            None => return Ok(Ok(head)),
            Some(r) => format!(
                "A new run of anchors was started at event {} as if a person had accepted that the logs differ, and this \
                 log has no passkey approval of that.",
                r.seq
            ),
        },
        Err(StoreError::Chain(ChainError::Truncated { head, anchor })) => format!(
            "This log ends at event {head}, but the outside copy has seen event {anchor}. Newer events were removed, or \
             an older copy of the database was put back."
        ),
        Err(StoreError::Chain(ChainError::AnchorMismatch { seq })) => format!(
            "Event {seq} is not the event the outside copy has seen. The log was rewritten, or this is another database."
        ),
        Err(StoreError::Chain(e)) => format!("The log itself is broken: {e}."),
        Err(StoreError::Corrupt(what)) => {
            format!("The log itself is broken: an event has an unreadable {what}.")
        }
        Err(e) => return Err(e),
    };
    let mut agrees_to = 0;
    for r in rows_binding.iter().rev() {
        let ours: Option<Vec<u8>> = sqlx::query_scalar("SELECT hash FROM events WHERE seq = ?")
            .bind(r.seq)
            .fetch_optional(store.pool())
            .await?;
        if ours.as_deref() == Some(&r.hash.0[..]) {
            agrees_to = r.seq;
            break;
        }
    }
    Ok(Err(Mismatch {
        what,
        agrees_to,
        next_epoch: rows.last().map_or(0, |r| r.epoch).max(epoch) + 1,
    }))
}

/// The first new run that no passkey approval in this log explains.
async fn unrecorded_run(store: &Store, rows: &[&Row]) -> Result<Option<Row>, StoreError> {
    for r in rows.iter().filter(|r| r.from.is_some()) {
        let approved: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM events e JOIN step_up_proofs p ON p.id = json_extract(e.data, '$.proof')
                 WHERE e.kind = 'anchor.restarted' AND e.seq <= ?
                   AND json_extract(e.data, '$.epoch') = ? AND json_extract(e.data, '$.from') = ?
                   AND p.action = 'anchor.ack')",
        )
        .bind(r.seq)
        .bind(r.epoch)
        .bind(r.from)
        .fetch_one(store.pool())
        .await?;
        if !approved {
            return Ok(Some((*r).clone()));
        }
    }
    Ok(None)
}

/// How the outside copy is doing, for the pages.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct AnchorState {
    pub epoch: i64,
    pub from_seq: i64,
    pub confirmed_seq: Option<i64>,
    pub confirmed_at: Option<i64>,
    pub problem: Option<String>,
    pub problem_since: Option<i64>,
    pub halted_at: Option<i64>,
    pub finding: Option<String>,
    pub next_epoch: Option<i64>,
    pub next_from: Option<i64>,
}

/// How the outside copy is doing.
///
/// # Errors
///
/// A database error.
pub async fn state(conn: &mut SqliteConnection) -> Result<AnchorState, sqlx::Error> {
    sqlx::query_as(
        "SELECT epoch, from_seq, confirmed_seq, confirmed_at, problem, problem_since, halted_at, finding,
                next_epoch, next_from
         FROM anchor_state WHERE id = 1",
    )
    .fetch_one(conn)
    .await
}

/// Checks the log and sends its head, in the background.
#[derive(Debug)]
pub struct Anchoring {
    /// `None` without an outside copy: then only the log's own links are checked.
    client: Option<Client>,
    store: Store,
    http: reqwest::Client,
    alert_key: Option<Arc<crate::sealed::AlertKey>>,
    /// When the whole log was last checked against the outside copy.
    checked: Option<Instant>,
    /// Whether the alert that the outside copy is away was sent.
    said_away: bool,
}

impl Anchoring {
    /// Anchoring for `cfg`, or a check of the log's own links without one.
    ///
    /// # Errors
    ///
    /// The key file cannot be used.
    pub fn new(
        cfg: Option<&AnchorConfig>,
        store: Store,
        http: reqwest::Client,
        alert_key: Option<Arc<crate::sealed::AlertKey>>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            client: cfg.map(|c| Client::new(c, http.clone())).transpose()?,
            store,
            http,
            alert_key,
            checked: None,
            said_away: false,
        })
    }

    /// Checks the whole log. Halts lending if it does not match.
    ///
    /// # Errors
    ///
    /// The database cannot be read or written.
    pub async fn check(&mut self) -> anyhow::Result<()> {
        let rows = match &self.client {
            None => Vec::new(),
            Some(c) => match c.fetch().await {
                Ok(rows) => rows,
                Err(e) => {
                    self.away(&e).await?;
                    // The log's own links can be checked all the same.
                    if let Err(m) = compare(&self.store, &[]).await? {
                        self.halt(&m).await?;
                    }
                    return Ok(());
                }
            },
        };
        self.reached().await?;
        let result = compare(&self.store, &rows).await?;
        self.checked = Some(Instant::now());
        match result {
            Err(m) => self.halt(&m).await,
            Ok(head) => {
                tracing::info!(
                    events = head.seq,
                    anchors = rows.len(),
                    "the event log matches"
                );
                self.lost(&rows).await
            }
        }
    }

    /// Alerts if the outside copy no longer has an anchor it once confirmed.
    async fn lost(&self, rows: &[Row]) -> anyhow::Result<()> {
        if self.client.is_none() {
            return Ok(());
        }
        let s = self.state().await?;
        let Some(seq) = s.confirmed_seq else {
            return Ok(());
        };
        if rows.iter().any(|r| r.epoch == s.epoch && r.seq == seq) {
            return Ok(());
        }
        let mut tx = self.store.begin_write().await?;
        sqlx::query(
            "UPDATE anchor_state SET confirmed_seq = NULL, confirmed_at = NULL WHERE id = 1",
        )
        .execute(tx.conn())
        .await?;
        tx.append_event(ev(
            "anchor.copy_lost",
            Actor::System,
            None,
            json!({ "confirmed_seq": seq, "anchors_there": rows.len() }),
        ))
        .await?;
        tx.commit().await?;
        self.alert(
            "Keyholder: the outside copy of the log lost data",
            &format!(
                "The anchor log on the other machine no longer has event {seq}, which it confirmed before. Keyholder goes \
                 on and sends new anchors, but changes to the log from before now can't be found from there. If nobody \
                 replaced or emptied it, look at that machine."
            ),
        )
        .await;
        Ok(())
    }

    /// Sends the head, if it moved since the last time and nothing is waiting for a person.
    ///
    /// # Errors
    ///
    /// The database cannot be read or written.
    pub async fn send(&mut self) -> anyhow::Result<()> {
        let Some(client) = &self.client else {
            return Ok(());
        };
        let s = self.state().await?;
        let head = self.store.head().await?;
        // A log that does not match must not be anchored as if it did.
        if s.halted_at.is_some() || head.seq == 0 || s.confirmed_seq == Some(head.seq) {
            return Ok(());
        }
        let sent = client
            .send(&Send {
                epoch: s.epoch,
                from: s.from_seq,
                seq: head.seq,
                hash: head.hash,
            })
            .await;
        match sent {
            Ok(Sent::Kept) => {
                self.reached().await?;
                self.store.record_anchor(head, CHANNEL).await?;
                sqlx::query(
                    "UPDATE anchor_state SET confirmed_seq = ?, confirmed_at = ? WHERE id = 1 AND epoch = ?",
                )
                .bind(head.seq)
                .bind(kh_store::now_ms())
                .bind(s.epoch)
                .execute(self.store.pool())
                .await?;
                Ok(())
            }
            // Someone else sent to it, or this log changed while running.
            Ok(Sent::Conflict) => self.check().await,
            Err(e) => self.away(&e).await,
        }
    }

    /// One round: the check if it is due, then the head.
    ///
    /// # Errors
    ///
    /// The database cannot be read or written.
    pub async fn step(&mut self) -> anyhow::Result<()> {
        if self.checked.is_none_or(|t| t.elapsed() >= CHECK_EVERY) {
            self.check().await?;
            // Not reached: nothing is sent before the check could be made.
            if self.checked.is_none() {
                return Ok(());
            }
        }
        self.send().await
    }

    async fn state(&self) -> Result<AnchorState, sqlx::Error> {
        state(&mut *self.store.pool().acquire().await?).await
    }

    async fn halt(&self, m: &Mismatch) -> anyhow::Result<()> {
        let mut tx = self.store.begin_write().await?;
        let standing: Option<String> =
            sqlx::query_scalar("SELECT finding FROM anchor_state WHERE id = 1")
                .fetch_one(tx.conn())
                .await?;
        sqlx::query(
            "UPDATE anchor_state SET halted_at = coalesce(halted_at, ?), finding = ?, next_epoch = ?, next_from = ?
             WHERE id = 1",
        )
        .bind(kh_store::now_ms())
        .bind(&m.what)
        .bind(m.next_epoch)
        .bind(m.agrees_to)
        .execute(tx.conn())
        .await?;
        if standing.is_some() {
            tx.commit().await?;
            return Ok(());
        }
        tx.append_event(ev(
            "anchor.mismatch",
            Actor::System,
            None,
            json!({ "what": m.what, "agrees_to": m.agrees_to }),
        ))
        .await?;
        tx.commit().await?;
        tracing::warn!(reason = %m.what, "the event log does not match; lending halted");
        self.alert(
            "Keyholder: its event log was changed, lending halted",
            &format!(
                "{} Lending is halted until you look into this and acknowledge it on the Now page. If you did not \
                 restore a backup, someone changed Keyholder's database: press \"Shut it all down\".",
                m.what
            ),
        )
        .await;
        Ok(())
    }

    async fn away(&mut self, e: &anyhow::Error) -> anyhow::Result<()> {
        let why: String = format!("{e:#}").chars().take(300).collect();
        let now = kh_store::now_ms();
        let since = match self.state().await?.problem_since {
            Some(t) => t,
            None => {
                tracing::warn!(reason = %why, "the outside copy of the event log did not answer");
                let mut tx = self.store.begin_write().await?;
                sqlx::query("UPDATE anchor_state SET problem = ?, problem_since = ? WHERE id = 1")
                    .bind(&why)
                    .bind(now)
                    .execute(tx.conn())
                    .await?;
                tx.append_event(ev(
                    "anchor.unreachable",
                    Actor::System,
                    None,
                    json!({ "why": why }),
                ))
                .await?;
                tx.commit().await?;
                now
            }
        };
        if !self.said_away && now - since >= AWAY_MS {
            self.said_away = true;
            self.alert(
                "Keyholder: the outside copy of the log is away",
                &format!(
                    "The anchor log on the other machine has not answered for 15 minutes ({why}). Lending goes on, but \
                     until it answers, a change to Keyholder's event log would not be found."
                ),
            )
            .await;
        }
        Ok(())
    }

    async fn reached(&mut self) -> anyhow::Result<()> {
        self.said_away = false;
        if self.state().await?.problem.is_none() {
            return Ok(());
        }
        let mut tx = self.store.begin_write().await?;
        sqlx::query("UPDATE anchor_state SET problem = NULL, problem_since = NULL WHERE id = 1")
            .execute(tx.conn())
            .await?;
        tx.append_event(ev("anchor.reachable", Actor::System, None, json!({})))
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn alert(&self, title: &str, message: &str) {
        let (_, failed) = crate::alerts::notify_all(
            self.store.pool(),
            self.alert_key.as_deref(),
            &self.http,
            crate::alerts::Weight::Important,
            title,
            message,
        )
        .await;
        if failed > 0 {
            tracing::warn!(failed, "some alert channels did not take the alert");
        }
    }
}

/// Goes on checking and sending in the background.
pub fn start(mut a: Anchoring) {
    tokio::spawn(async move {
        loop {
            if let Err(e) = a.step().await {
                tracing::warn!(error = %e, "could not anchor the event log");
            }
            tokio::time::sleep(SEND_EVERY).await;
        }
    });
}
