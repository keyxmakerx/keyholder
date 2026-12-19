//! Errors. None of them ever holds a value or a token.

use std::fmt;

/// Everything that can go wrong in `kh`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The command line or the settings are wrong. Nothing was sent.
    #[error("{0}")]
    Usage(String),
    /// The settings are unsafe or incomplete. Nothing was sent.
    #[error("{0}")]
    Config(String),
    /// Keyholder answered with a refusal.
    #[error("{0}")]
    Refused(Refusal),
    /// Keyholder could not be reached, or its answer could not be read.
    #[error("{0}")]
    Transport(String),
    /// This client does not match a hash the server publishes.
    #[error("{0}")]
    SelfCheck(String),
    /// A local file or process operation failed.
    #[error("{what}: {source}")]
    Io {
        /// What was being done.
        what: String,
        /// The underlying error.
        source: std::io::Error,
    },
}

/// A refusal from the server, already cleaned for showing in a terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The HTTP status.
    pub status: u16,
    /// The machine-readable code, such as `ceiling` or `paused`.
    pub code: String,
    /// The server's plain sentence.
    pub message: String,
    /// The ceiling rule that was broken, when there is one.
    pub rule: Option<String>,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Keyholder refused ({}", self.code)?;
        if let Some(rule) = &self.rule {
            write!(f, ", rule {rule}")?;
        }
        write!(f, "): {}", self.message)
    }
}

impl Error {
    /// Wraps an I/O error with what was being done.
    pub fn io(what: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            what: what.into(),
            source,
        }
    }

    /// The process exit code for this error.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) => 2,
            Self::Config(_) => 78,
            Self::Refused(_) => 77,
            Self::Transport(_) => 69,
            Self::SelfCheck(_) => 79,
            Self::Io { .. } => 74,
        }
    }
}
