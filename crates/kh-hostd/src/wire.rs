//! The messages between the helper's two processes. Both ends are the helper's own, but the network process is not
//! trusted: whatever it passes on is checked in the root process.

use crate::records::Report;
use crate::trust::Signed;
use kh_core::activity::{Answer, Batch, Recording};
use kh_core::id::{FolderLoanId, RootRunId};
use kh_proof::enrol::TrustedKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The most bytes in any message between the two processes.
pub const MAX_NET_BYTES: usize = 1024 * 1024 + 64 * 1024;

/// Where Keyholder is, and how the network process proves itself there. The first message it gets. The token is
/// never in a file that the network process can read.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connect {
    /// Keyholder's address: `https://` and nothing after the host and port.
    pub origin: String,
    /// The only CA certificates that count, each in base64. Empty while the machine is being added, when the
    /// machine's own list and Mozilla's do.
    pub ca: Vec<String>,
    /// The machine's token. Empty while the machine is being added.
    pub token: String,
}

impl std::fmt::Debug for Connect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Connect({})", self.origin)
    }
}

/// What the root process asks of the network process: one call to Keyholder each.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "call", rename_all = "snake_case", deny_unknown_fields)]
pub enum Call {
    /// Find Keyholder, and the CA that vouches for it. Only while the machine is being added.
    Find,
    /// Add this machine.
    Enrol {
        /// The helper's random number, in hex.
        random: String,
        /// The proof that it knows the code, in hex.
        proof: String,
    },
    /// Fetch the newest policy.
    Policy,
    /// Tell it what is in force here.
    Status {
        /// The accepted serial.
        accepted_serial: u64,
        /// Whether the disk is nearly full.
        low_disk: bool,
        /// How recording stands, if the caller knows.
        recording: Option<Recording>,
        /// When records were lost, if the owner hasn't looked since.
        lost_at: Option<u64>,
    },
    /// Fetch what the owner signed for the recording here, waiting up to 25 seconds for something.
    Orders,
    /// Answer one of those.
    Answered {
        /// The order's id.
        id: String,
        /// The answer.
        answer: Answer,
    },
    /// Pass on a summary of what was recorded.
    Activity {
        /// The summary.
        batch: Batch,
    },
    /// Pass on a request.
    Ask {
        /// The run document's exact text.
        run: String,
        /// The agent's reason.
        reason: String,
        /// The input files.
        files: BTreeMap<String, String>,
    },
    /// Record a request that was refused here.
    Refused {
        /// Its id.
        id: RootRunId,
        /// The account.
        account: String,
        /// The task, or `one-off`.
        task: String,
        /// The agent's reason.
        reason: String,
        /// The rule.
        rule: String,
    },
    /// Wait for a decision, up to 25 seconds.
    Wait {
        /// The request.
        id: RootRunId,
    },
    /// The agent gave up.
    Cancel {
        /// The request.
        id: RootRunId,
    },
    /// Record the start.
    Start {
        /// The request.
        id: RootRunId,
    },
    /// Report the result.
    Result {
        /// The request.
        id: RootRunId,
        /// How it ended.
        report: Report,
    },
    /// Pass on that an account asks for a folder.
    FolderAsk {
        /// The folder document's exact text.
        folder: String,
        /// The agent's reason.
        reason: String,
    },
    /// Record a folder request that was refused here.
    FolderRefused {
        /// Its id.
        id: FolderLoanId,
        /// The account.
        account: String,
        /// What it asked for.
        path: String,
        /// Whether to write to it.
        write: bool,
        /// The agent's reason.
        reason: String,
        /// The rule.
        rule: String,
    },
    /// Ask what to do about a folder.
    FolderWait {
        /// The loan.
        id: FolderLoanId,
        /// What is done now: `wait`, `lend` or `close`.
        known: String,
        /// Whether to wait up to 25 seconds for something else.
        wait: bool,
    },
    /// The agent gave up on a folder.
    FolderCancel {
        /// The request.
        id: FolderLoanId,
    },
    /// Record that a folder is about to open.
    FolderStart {
        /// The request.
        id: FolderLoanId,
    },
    /// Report what was done with a folder.
    FolderReport {
        /// The loan.
        id: FolderLoanId,
        /// What.
        report: FolderReport,
    },
}

/// What this machine did with a folder, in the form that Keyholder takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum FolderReport {
    /// It is open.
    Opened,
    /// It is closed for now.
    Closed {
        /// Why.
        why: String,
    },
    /// Some of it can't be taken back yet.
    Stuck,
    /// It is over.
    Ended {
        /// Why.
        why: String,
        /// How many of the account's files went to the folder's owner.
        handed_over: u32,
        /// How many programs were ended.
        programs_ended: u32,
        /// How many of the account's files have another name outside.
        linked_outside: u32,
        /// How many of the first files weren't there any more.
        not_found: u32,
    },
}

/// A passkey that another vouched for.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vouched {
    /// The new one.
    pub passkey: TrustedKey,
    /// The signature.
    pub proof: Signed,
}

/// Something about the recording that the owner signed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Order {
    /// Keyholder's id for it.
    pub id: String,
    /// What it is about, by the step-up's name.
    pub action: String,
    /// The signature.
    pub proof: Signed,
}

/// The newest policy, as Keyholder has it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewPolicy {
    /// This machine's part.
    pub section: Option<String>,
    /// The signature over the list.
    pub proof: Signed,
}

/// Keyholder's answer to one [`Call`]. None of it is believed without a check.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum Reply {
    /// Keyholder answers there.
    Found {
        /// The CA certificate that vouched for it, in base64. `None` if one was given.
        ca: Option<String>,
        /// Whether Keyholder runs on this very machine.
        here: bool,
    },
    /// The enrolment's answer.
    Enrolled {
        /// Its exact text.
        answer: String,
        /// Keyholder's proof over it, in hex.
        proof: String,
    },
    /// Done.
    Done,
    /// How a request stands.
    State {
        /// `pending`, `approved`, `declined`, `expired`, `cancelled` and so on.
        state: String,
        /// The owner's signature, once approved.
        proof: Option<Signed>,
    },
    /// How a folder stands.
    Folder {
        /// The state of the request, as in [`Reply::State`].
        state: String,
        /// `wait`, `lend`, `close` or `end`.
        order: String,
        /// How long the owner approved.
        minutes: Option<u32>,
        /// The owner's signature, once approved.
        proof: Option<Signed>,
    },
    /// What the owner signed for the recording.
    Orders {
        /// Oldest first.
        orders: Vec<Order>,
    },
    /// The policy.
    Policy {
        /// The newest one, if there is any.
        policy: Option<NewPolicy>,
        /// The owners' passkeys that still exist.
        passkeys: Vec<String>,
        /// The newer ones, with who vouched for them.
        trusts: Vec<Vouched>,
    },
    /// Keyholder said no, with one of its stable codes.
    No {
        /// The code.
        code: String,
    },
    /// Keyholder didn't answer, or not in a way that makes sense.
    Unreachable,
}

/// Any message with a number, so that several calls can be under way at once.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Numbered<T> {
    /// The call's number.
    pub n: u64,
    /// The message.
    pub body: T,
}
