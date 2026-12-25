use kh_core::event::ChainError;

/// What can go wrong in the store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// A database error, including a trigger or constraint refusing a change.
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    /// The database file was deleted, or another one was put in its place, while it was open.
    #[error("the database file was deleted or replaced while Keyholder ran")]
    Replaced,
    /// A migration failed.
    #[error("migration: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    /// The event log failed to verify.
    #[error("the event log failed to verify: {0}")]
    Chain(#[from] ChainError),
    /// Event data could not be encoded.
    #[error("event data: {0}")]
    Json(#[from] serde_json::Error),
    /// Event data is over the limit.
    #[error("event data is {bytes} bytes, over the limit")]
    EventTooLarge {
        /// Its size.
        bytes: usize,
    },
    /// The row was not in a state that allows the change: not pending, not
    /// issuing, or already ended.
    #[error("the row is not in a state that allows this change")]
    NotPending,
    /// A stored value is malformed.
    #[error("the database holds a malformed value: {0}")]
    Corrupt(&'static str),
}

impl StoreError {
    /// The message of a trigger or constraint that refused a change, if that
    /// is what this is.
    #[must_use]
    pub fn refusal(&self) -> Option<&str> {
        match self {
            Self::Db(sqlx::Error::Database(e)) => Some(e.message()),
            _ => None,
        }
    }
}
