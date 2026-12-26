//! How `kh sudo` and `kh folder` talk with the machine's helper: a length in four bytes, then JSON with fixed fields.
//!
//! A message over the limit for its direction ends the connection before it is read.

use crate::id::{DeliveryId, FolderLoanId, RootRunId};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, ErrorKind, Read, Write};

/// Where the helper listens for agents.
pub const SOCKET: &str = "/run/kh-hostd/agent.sock";
/// The most bytes in what `kh sudo` sends: 128 KiB of files with room for JSON's escapes.
pub const MAX_ASK_BYTES: usize = 512 * 1024;
/// The most bytes in what the helper tells `kh sudo`.
pub const MAX_SAY_BYTES: usize = 8 * 1024;

/// What an agent asks for. It names neither itself nor its account: the helper finds those out.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    /// The agent's reason, for the owner.
    pub reason: String,
    /// What to run.
    pub what: What,
    /// Input files: their contents, by name.
    #[serde(default)]
    pub files: BTreeMap<String, String>,
}

/// A task, a one-off command, or something about folders.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum What {
    /// One of the owner's tasks.
    Task {
        /// Its name.
        name: String,
        /// The inputs that aren't files.
        inputs: BTreeMap<String, String>,
    },
    /// An exact command.
    OneOff {
        /// The program's whole path.
        program: String,
        /// Its arguments.
        args: Vec<String>,
    },
    /// A folder for some time.
    Folder {
        /// Its whole real path.
        path: String,
        /// Whether to write to it too.
        write: bool,
        /// For how long.
        minutes: u32,
        /// Files in it that look like secrets and are needed all the same, by their paths from the folder.
        include: BTreeSet<String>,
    },
    /// The folders this account has now.
    FolderList,
    /// Giving a folder back early.
    FolderDone {
        /// The loan.
        id: FolderLoanId,
    },
    /// The value of a key for a service.
    Delivery {
        /// The name of the owner's rule.
        name: String,
    },
    /// What this account may ask to have delivered, and what is.
    DeliveryList,
}

/// Something that the caller may ask to have delivered. It never says anything of the value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delivered {
    /// The name of the owner's rule.
    pub name: String,
    /// The delivery, if its value is there now.
    pub id: Option<DeliveryId>,
    /// What the key is called.
    pub key_name: String,
    /// The service.
    pub service: String,
    /// Where the service finds the value.
    pub place: String,
    /// Whether the service restarts when the value arrives.
    pub restart: bool,
}

/// A folder that is lent to the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LentFolder {
    /// The loan.
    pub id: FolderLoanId,
    /// The folder.
    pub path: String,
    /// Where the caller finds it.
    pub place: String,
    /// Whether it may write there.
    pub write: bool,
    /// How many minutes are left, rounded up.
    pub minutes_left: u32,
    /// Whether it is closed for now.
    pub closed: bool,
}

/// What the helper tells `kh sudo` and `kh folder`. The words are the helper's own, never Keyholder's or the program's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "say", rename_all = "snake_case", deny_unknown_fields)]
pub enum Say {
    /// The helper has it, and is checking.
    Received,
    /// Keyholder holds the request, and the owner has to approve it.
    Waiting {
        /// The request.
        id: RootRunId,
    },
    /// The same for a folder.
    FolderWaiting {
        /// The request.
        id: FolderLoanId,
    },
    /// The same for a delivery.
    DeliveryWaiting {
        /// The request.
        id: DeliveryId,
    },
    /// The folder closes now, and every program of the account ends with it, the caller's too.
    EndsAll,
    /// Approved, checked again, and about to start.
    Starting,
    /// The end: the folder is open.
    Lent {
        /// How.
        folder: LentFolder,
    },
    /// The end: the caller's folders.
    Folders {
        /// All of them.
        folders: Vec<LentFolder>,
    },
    /// The end: the value is where the service finds it.
    Delivered {
        /// What and where.
        delivery: Box<Delivered>,
    },
    /// The end: what the caller may ask to have delivered.
    Deliveries {
        /// All of it.
        deliveries: Vec<Delivered>,
    },
    /// The end: the folder is given back.
    GivenBack,
    /// The end: it ran and exited by itself.
    Exited {
        /// Its exit code.
        code: u8,
    },
    /// The end: it ran, and a signal ended it.
    Killed,
    /// The end: it ran, and was ended at its timeout.
    TimedOut,
    /// The end: not allowed. Nothing ran.
    Refused {
        /// A stable name.
        rule: String,
        /// Why, for a person.
        message: String,
    },
    /// The end: the owner said no.
    Declined,
    /// The end: nobody decided in time, or it was called off.
    Expired,
    /// The end: something didn't work. Nothing ran, unless `started`.
    Failed {
        /// `keyholder` or `machine`.
        part: String,
        /// What failed.
        message: String,
        /// Whether the program may have run.
        started: bool,
    },
}

impl Say {
    /// Whether nothing comes after this.
    #[must_use]
    pub const fn is_end(&self) -> bool {
        !matches!(
            self,
            Self::Received
                | Self::Waiting { .. }
                | Self::FolderWaiting { .. }
                | Self::DeliveryWaiting { .. }
                | Self::EndsAll
                | Self::Starting
        )
    }
}

/// Writes one message.
///
/// # Errors
///
/// The other side is gone, or the message is over `max`.
pub fn send<T: Serialize>(to: &mut impl Write, message: &T, max: usize) -> io::Result<()> {
    let body = serde_json::to_vec(message)?;
    let len = u32::try_from(body.len())
        .ok()
        .filter(|_| body.len() <= max)
        .ok_or(ErrorKind::InvalidInput)?;
    let mut all = len.to_be_bytes().to_vec();
    all.extend(body);
    to.write_all(&all)?;
    to.flush()
}

/// Reads one message.
///
/// # Errors
///
/// The other side is gone, or sent something over `max` or not in the expected form.
pub fn receive<T: DeserializeOwned>(from: &mut impl Read, max: usize) -> io::Result<T> {
    let mut len = [0; 4];
    from.read_exact(&mut len)?;
    let len = usize::try_from(u32::from_be_bytes(len))
        .ok()
        .filter(|l| *l <= max)
        .ok_or(ErrorKind::InvalidData)?;
    // Read as it comes, so that a length alone can't make the helper set memory aside.
    let mut body = Vec::new();
    if from.take(len as u64).read_to_end(&mut body)? != len {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    serde_json::from_slice(&body).map_err(|_| ErrorKind::InvalidData.into())
}
