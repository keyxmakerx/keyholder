//! Keyholder's own database and event log.
//!
//! SQLite schema and migrations, the triggers that make ended loans and
//! decided requests immutable, and the append-only, hash-chained event log
//! with its verifier.
//!
//! Every change that matters is written together with its event in one
//! transaction: open one with [`Store::begin_write`], make the change, call
//! [`WriteTx::append_event`], then [`WriteTx::commit`]. Write transactions
//! start with `BEGIN IMMEDIATE`, so two writers never race for the head of
//! the chain; the second waits for the first.
//!
//! Spec: sections 4.6 and 6.1. Encoding of the chain: `docs/event-chain.md`.

mod error;
mod file;
pub mod rows;

pub use error::StoreError;

use file::OpenFiles;

use kh_core::event::{Actor, Anchor, ChainRecord, EventHash, EventKind, Head, Verifier};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteConnection, SqliteJournalMode, SqlitePool, SqlitePoolOptions,
    SqliteSynchronous,
};
use sqlx::{Row, Sqlite, Transaction};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The id of the one identity that nobody can be. It holds the loans that deliveries read with (decision 0007), so no
/// agent can be handed one. Migration 0090 makes it, and refuses it a token.
pub const DELIVERIES_IDENTITY: &str = "i_00000000000000000000000000";

/// The migrations in `crates/kh-store/migrations`, built into the binary.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// The most bytes of JSON one event may carry. The schema enforces the same.
pub const MAX_EVENT_DATA: usize = 16 * 1024;

/// The database.
#[derive(Debug, Clone)]
pub struct Store {
    pool: SqlitePool,
    /// `None` in memory.
    files: Option<Arc<OpenFiles>>,
}

impl Store {
    /// Opens or creates the database file at `path` and runs any pending
    /// migrations.
    ///
    /// # Errors
    ///
    /// Fails if the file cannot be opened or a migration fails.
    pub async fn open(path: &Path) -> Result<Self, StoreError> {
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true);
        Self::with_options(opts, 8, Some(path)).await
    }

    /// An in-memory database, for tests. It lives as long as the store.
    ///
    /// # Errors
    ///
    /// Fails if a migration fails.
    pub async fn open_in_memory() -> Result<Self, StoreError> {
        let opts = SqliteConnectOptions::new().in_memory(true);
        // One connection, so every query sees the same in-memory database.
        Self::with_options(opts, 1, None).await
    }

    async fn with_options(
        opts: SqliteConnectOptions,
        max: u32,
        path: Option<&Path>,
    ) -> Result<Self, StoreError> {
        let opened: Arc<OnceLock<Arc<OpenFiles>>> = Arc::default();
        let first = opened.clone();
        let opts = opts
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .busy_timeout(Duration::from_secs(10))
            // Schema objects may not call functions with side effects.
            .pragma("trusted_schema", "OFF");
        let pool = SqlitePoolOptions::new()
            .max_connections(max)
            // An in-memory database disappears with its last connection.
            .idle_timeout(None)
            .max_lifetime(None)
            // The pool opens more connections later, by path. One to another file would split the writes over two.
            .after_connect(move |_, _| {
                let same = first.get().is_none_or(|f| f.are_in_place());
                Box::pin(async move {
                    same.then_some(())
                        .ok_or_else(|| sqlx::Error::Io(std::io::Error::other(StoreError::Replaced)))
                })
            })
            // No `min_connections`: sqlx keeps it from a background task, which can race with this
            // first connection. Two of them switching a new file to WAL fail at once with
            // "database is locked", whatever the busy timeout.
            .connect_with(opts)
            .await?;
        let files = match path {
            Some(p) => {
                let f = Arc::new(OpenFiles::of(p).map_err(sqlx::Error::Io)?);
                Some(opened.get_or_init(|| f).clone())
            }
            None => None,
        };
        MIGRATOR.run(&pool).await?;
        if let Some(f) = &files {
            f.add_beside().map_err(sqlx::Error::Io)?;
        }
        Ok(Self { pool, files })
    }

    /// Checks that the database file, its write-ahead log and the log's index are still the ones that were opened. After
    /// one was deleted or replaced, SQLite would go on with the old one, and what it writes would be gone at the next
    /// start.
    ///
    /// # Errors
    ///
    /// [`StoreError::Replaced`] if it isn't.
    pub fn check_file(&self) -> Result<(), StoreError> {
        match &self.files {
            Some(f) if !f.are_in_place() => Err(StoreError::Replaced),
            _ => Ok(()),
        }
    }

    /// The connection pool, for reads.
    #[must_use]
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Starts a write transaction.
    ///
    /// # Errors
    ///
    /// Fails if the database is busy for longer than the busy timeout, or its file was deleted or replaced.
    pub async fn begin_write(&self) -> Result<WriteTx, StoreError> {
        // Before, because the pool would try for 30 seconds to open a connection. After, because it can take a while.
        self.check_file()?;
        let tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        self.check_file()?;
        Ok(WriteTx { tx })
    }

    /// Appends one event on its own.
    ///
    /// # Errors
    ///
    /// See [`WriteTx::append_event`].
    pub async fn append_event(&self, event: NewEvent) -> Result<EventRef, StoreError> {
        let mut tx = self.begin_write().await?;
        let r = tx.append_event(event).await?;
        tx.commit().await?;
        Ok(r)
    }

    /// The newest event's position and hash, or position 0 and the genesis
    /// hash for an empty log. This is what gets anchored outside.
    ///
    /// # Errors
    ///
    /// Fails on a database error, or a stored hash of the wrong length.
    pub async fn head(&self) -> Result<Head, StoreError> {
        let mut conn = self.pool.acquire().await?;
        head(&mut conn).await
    }

    /// Notes that the head was sent to `channel`.
    ///
    /// # Errors
    ///
    /// Fails if `head` is not an event in the log.
    pub async fn record_anchor(&self, head: Head, channel: &str) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO event_anchors (seq, hash, channel, sent_at) VALUES (?, ?, ?, ?)")
            .bind(head.seq)
            .bind(&head.hash.0[..])
            .bind(channel)
            .bind(now_ms())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The anchors Keyholder recorded itself.
    ///
    /// # Errors
    ///
    /// Fails on a database error, or a stored hash of the wrong length.
    pub async fn recorded_anchors(&self) -> Result<Vec<Anchor>, StoreError> {
        let rows = sqlx::query("SELECT seq, hash FROM event_anchors ORDER BY seq")
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|r| {
                Ok(Anchor {
                    seq: r.try_get("seq")?,
                    hash: hash_col(r, "hash")?,
                })
            })
            .collect()
    }

    /// Walks the whole log, recomputing every hash, and checks it against
    /// the anchors Keyholder recorded and against `outside`, copies of the
    /// head read back from outside the app (alert channels, the log stack).
    ///
    /// Returns the head of the verified chain.
    ///
    /// # Errors
    ///
    /// [`StoreError::Chain`] names the first event that fails.
    pub async fn verify(&self, outside: &[Anchor]) -> Result<Head, StoreError> {
        let mut anchors = self.recorded_anchors().await?;
        anchors.extend_from_slice(outside);
        let mut verifier = Verifier::new(anchors);
        // Read in pages so a long log never sits in memory at once.
        let mut after = 0i64;
        loop {
            let rows = sqlx::query(
                "SELECT seq, at_ms, kind, actor, subject, data, prev_hash, hash
                 FROM events WHERE seq > ? ORDER BY seq LIMIT 1000",
            )
            .bind(after)
            .fetch_all(&self.pool)
            .await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let (record, hash) = chain_row(row)?;
                verifier.push(&record, hash)?;
                after = record.seq;
            }
        }
        Ok(verifier.finish()?)
    }

    /// Events after position `after`, oldest first, at most `limit`.
    ///
    /// # Errors
    ///
    /// Fails on a database error or a malformed row.
    pub async fn events_after(
        &self,
        after: i64,
        limit: u32,
    ) -> Result<Vec<StoredEvent>, StoreError> {
        let rows = sqlx::query(
            "SELECT seq, at_ms, kind, actor, subject, data, prev_hash, hash
             FROM events WHERE seq > ? ORDER BY seq LIMIT ?",
        )
        .bind(after)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| chain_row(r).map(|(record, hash)| StoredEvent { record, hash }))
            .collect()
    }
}

/// A write transaction. Dropping it without [`WriteTx::commit`] rolls back.
#[derive(Debug)]
pub struct WriteTx {
    tx: Transaction<'static, Sqlite>,
}

impl WriteTx {
    /// The connection, for the change that goes with the event.
    pub fn conn(&mut self) -> &mut SqliteConnection {
        &mut self.tx
    }

    /// Appends an event at the head of the chain.
    ///
    /// # Errors
    ///
    /// Fails if the data is too large, or on a database error. The schema's
    /// triggers refuse an event that does not follow the head.
    pub async fn append_event(&mut self, event: NewEvent) -> Result<EventRef, StoreError> {
        let data = serde_json::to_string(&event.data)?;
        if data.len() > MAX_EVENT_DATA {
            return Err(StoreError::EventTooLarge { bytes: data.len() });
        }
        let head = head(&mut self.tx).await?;
        let record = ChainRecord {
            seq: head.seq + 1,
            at_ms: now_ms(),
            kind: event.kind.as_str().to_owned(),
            actor: event.actor.to_string(),
            subject: event.subject,
            data,
            prev_hash: head.hash,
        };
        let hash = record.hash();
        sqlx::query(
            "INSERT INTO events (seq, at_ms, kind, actor, subject, data, prev_hash, hash)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(record.seq)
        .bind(record.at_ms)
        .bind(&record.kind)
        .bind(&record.actor)
        .bind(&record.subject)
        .bind(&record.data)
        .bind(&record.prev_hash.0[..])
        .bind(&hash.0[..])
        .execute(&mut *self.tx)
        .await?;
        Ok(EventRef {
            seq: record.seq,
            hash,
        })
    }

    /// Commits the change and its events.
    ///
    /// # Errors
    ///
    /// Fails on a database error; nothing is written then.
    pub async fn commit(self) -> Result<(), StoreError> {
        self.tx.commit().await?;
        Ok(())
    }

    /// Rolls back explicitly.
    ///
    /// # Errors
    ///
    /// Fails on a database error.
    pub async fn rollback(self) -> Result<(), StoreError> {
        self.tx.rollback().await?;
        Ok(())
    }
}

/// An event to append.
///
/// `data` must never hold a secret value, a token, a setup code or a raw
/// signed assertion. AI-written text in it must have passed
/// [`kh_core::text`] validation.
#[derive(Debug, Clone)]
pub struct NewEvent {
    /// What happened, such as `loan.created`.
    pub kind: EventKind,
    /// Who caused it.
    pub actor: Actor,
    /// The id it is about, if any.
    pub subject: Option<String>,
    /// Details, as a JSON object.
    pub data: serde_json::Map<String, serde_json::Value>,
}

impl NewEvent {
    /// An event with no subject and no data.
    #[must_use]
    pub fn new(kind: EventKind, actor: Actor) -> Self {
        Self {
            kind,
            actor,
            subject: None,
            data: serde_json::Map::new(),
        }
    }

    /// Sets the subject.
    #[must_use]
    pub fn subject(mut self, subject: impl ToString) -> Self {
        self.subject = Some(subject.to_string());
        self
    }

    /// Adds one field to the data.
    #[must_use]
    pub fn with(mut self, key: &str, value: impl Into<serde_json::Value>) -> Self {
        self.data.insert(key.to_owned(), value.into());
        self
    }
}

/// Where an appended event landed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventRef {
    /// Its position.
    pub seq: i64,
    /// Its hash.
    pub hash: EventHash,
}

/// An event as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEvent {
    /// The hashed fields.
    pub record: ChainRecord,
    /// The stored hash.
    pub hash: EventHash,
}

async fn head(conn: &mut SqliteConnection) -> Result<Head, StoreError> {
    let row = sqlx::query("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1")
        .fetch_optional(conn)
        .await?;
    match row {
        None => Ok(Head {
            seq: 0,
            hash: EventHash::GENESIS,
        }),
        Some(r) => Ok(Head {
            seq: r.try_get("seq")?,
            hash: hash_col(&r, "hash")?,
        }),
    }
}

fn chain_row(r: &sqlx::sqlite::SqliteRow) -> Result<(ChainRecord, EventHash), StoreError> {
    let record = ChainRecord {
        seq: r.try_get("seq")?,
        at_ms: r.try_get("at_ms")?,
        kind: r.try_get("kind")?,
        actor: r.try_get("actor")?,
        subject: r.try_get("subject")?,
        data: r.try_get("data")?,
        prev_hash: hash_col(r, "prev_hash")?,
    };
    Ok((record, hash_col(r, "hash")?))
}

fn hash_col(r: &sqlx::sqlite::SqliteRow, col: &str) -> Result<EventHash, StoreError> {
    let b: Vec<u8> = r.try_get(col)?;
    let a: [u8; 32] = b
        .try_into()
        .map_err(|_| StoreError::Corrupt("a stored hash is not 32 bytes"))?;
    Ok(EventHash(a))
}

/// Now, in Unix milliseconds.
#[must_use]
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}
