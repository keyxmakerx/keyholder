//! What the watcher's process and the server say to each other (decision 0008).
//!
//! As with the broker, `kh-watcher` opens a connection to the server's Unix socket, sends one [`Ask`] and reads one
//! [`Answer`], each as JSON after its length.

use serde::{Deserialize, Serialize};

use crate::desk::Secret;
use crate::id::ReviewId;
use crate::model::string_enum;

/// The longest message in bytes. A copy with its quotes escaped is the largest.
pub const MAX_MESSAGE: usize = 1024 * 1024;

/// How often `kh-watcher` asks, in seconds.
pub const POLL_SECS: u64 = 3;

string_enum!(
    /// How a service wants to be asked.
    Format {
        /// The Anthropic Messages API.
        Anthropic => "anthropic",
        /// Chat completions as OpenAI has them, which many services take.
        OpenAi => "openai",
        /// Claude Code, which runs next to `kh-watcher` without tools and has a login of its own.
        ClaudeCode => "claude_code",
    }
);

string_enum!(
    /// Why a review didn't work out.
    Trouble {
        /// The service didn't take the key.
        KeyRefused => "key_refused",
        /// It doesn't have the model, or the address is wrong.
        NotFound => "not_found",
        /// It is too busy, or the account's limit is reached.
        Busy => "busy",
        /// It didn't take the request.
        Refused => "refused",
        /// It couldn't be reached.
        Unreachable => "unreachable",
        /// It took too long.
        TooSlow => "too_slow",
        /// The model declined to answer.
        Declined => "declined",
        /// Claude Code isn't installed next to `kh-watcher`.
        NotInstalled => "not_installed",
        /// Claude Code isn't signed in.
        NotSignedIn => "not_signed_in",
        /// Claude Code gave the model a tool, which it must not.
        HadTools => "had_tools",
        /// The answer was cut off, or wasn't in the form that was asked for.
        BadAnswer => "bad_answer",
        /// It missed the planted line.
        MissedPlanted => "missed_planted",
        /// `kh-watcher` didn't fetch it, or never said how it went.
        NotDone => "not_done",
        /// The service was disconnected.
        Disconnected => "disconnected",
    }
);

impl Trouble {
    /// What happened, as a sentence.
    #[must_use]
    pub fn words(self) -> &'static str {
        match self {
            Self::KeyRefused => "The service didn't take the key.",
            Self::NotFound => "The service doesn't know that model, or the address is wrong.",
            Self::Busy => "The service is too busy, or your limit there is reached.",
            Self::Refused => "The service didn't take the request.",
            Self::Unreachable => "The service couldn't be reached.",
            Self::TooSlow => "The service took too long.",
            Self::Declined => "The model declined to answer.",
            Self::NotInstalled => {
                "Claude Code isn't installed in the watcher's container. \"The AI review\" in deploy/README.md says how."
            }
            Self::NotSignedIn => {
                "Claude Code isn't signed in. Sign in once in the watcher's container. \"The AI review\" in \
                 deploy/README.md says how."
            }
            Self::HadTools => {
                "Claude Code gave the model tools, which a review must not have. The answer was thrown away."
            }
            Self::BadAnswer => "The answer wasn't in the form that Keyholder asked for.",
            Self::MissedPlanted => "The model missed the line that Keyholder had planted.",
            Self::NotDone => "The watcher's own service isn't running, or stopped half way.",
            Self::Disconnected => "The service was disconnected.",
        }
    }
}

/// A service to connect. Only `kh-watcher` keeps the key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connect {
    /// Made up by the server for this connection.
    pub id: String,
    /// How to ask it.
    pub format: Format,
    /// Its base address, over https.
    pub url: String,
    /// The model.
    pub model: String,
    /// The service's key. Empty for Claude Code: Keyholder never gets that login.
    pub key: Secret,
}

/// Lines to review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Review {
    /// The review.
    pub id: ReviewId,
    /// The connection it is for. Another one must not get it.
    pub connection: String,
    /// The lines.
    pub text: String,
}

/// How a review went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The service answered.
    Answered {
        /// What it wrote.
        text: String,
        /// Tokens it read, by its own count.
        tokens_in: u64,
        /// Tokens it wrote.
        tokens_out: u64,
    },
    /// It didn't.
    Failed(Trouble),
}

/// `kh-watcher` to the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ask", rename_all = "snake_case")]
pub enum Ask {
    /// Is there something to do?
    Next {
        /// The connection that it has.
        connection: Option<String>,
        /// The review that it works on. It gets no other one meanwhile.
        working_on: Option<ReviewId>,
    },
    /// A service was tried, and is kept if it worked.
    Connected {
        /// The connection.
        id: String,
        /// Why it isn't kept.
        trouble: Option<Trouble>,
    },
    /// A review is over.
    Done {
        /// The review.
        id: ReviewId,
        /// How it went.
        outcome: Outcome,
    },
}

/// The server to `kh-watcher`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub enum Answer {
    /// Nothing to do, or noted.
    Nothing,
    /// Try this service, and keep it if it works.
    Connect(Box<Connect>),
    /// Stop what you do, and delete the connection and its key.
    Forget,
    /// Have this reviewed.
    Review(Box<Review>),
}
