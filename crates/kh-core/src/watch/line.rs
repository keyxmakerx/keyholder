//! One line of the stricter copy, as it is sent.

use std::collections::BTreeSet;

use serde::Serialize;

/// One line of a copy.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Line {
    /// Its number, only valid in this copy.
    pub n: usize,
    /// Minutes since the first line.
    pub minute: i64,
    /// What happened.
    #[serde(flatten)]
    pub what: What,
    /// How often it happened.
    #[serde(skip_serializing_if = "is_one")]
    pub times: i64,
    /// What Keyholder worked out about it.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub facts: BTreeSet<String>,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde asks for a reference"
)]
fn is_one(n: &i64) -> bool {
    *n == 1
}

/// What happened, in the stricter form.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum What {
    /// A program was started.
    Program {
        /// Its file.
        program: String,
        /// Its arguments.
        #[serde(skip_serializing_if = "String::is_empty")]
        args: String,
    },
    /// A file in a lent folder was used.
    File {
        /// How.
        action: String,
        /// Which, or the folder of many.
        path: String,
        /// Its new name.
        #[serde(skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        /// How many, if there are many in that folder.
        #[serde(skip_serializing_if = "Option::is_none")]
        files: Option<usize>,
        /// With which program.
        #[serde(skip_serializing_if = "String::is_empty")]
        program: String,
    },
    /// The AI asked for something.
    Request {
        /// What for.
        wants: String,
        /// Its reason.
        reason: String,
        /// What became of it.
        answer: String,
    },
}

/// The fact on a line whose program this AI didn't use before.
pub const NEW_PROGRAM: &str = "program new for this AI";
