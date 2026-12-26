//! What the broker and the server say to each other (decision 0002).
//!
//! The broker opens a connection to the server's Unix socket, sends one
//! [`Ask`] and reads one [`Answer`]. Each is JSON after its length as four
//! big-endian bytes. This module holds the messages and their encoding; the
//! two ends do the I/O.

use crate::broker::Destination;
use crate::id::{KeyId, UseId};
use crate::model::{KeyKind, string_enum};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use zeroize::Zeroizing;

/// The longest message, in bytes. A destination with its CA is the largest part.
pub const MAX_MESSAGE: usize = 128 * 1024;

/// A header on every request the broker sends to a service. The server and the broker refuse a
/// request that carries it, so the broker cannot be aimed at either through another name. It is
/// no secret, and it is part of the request, so sharing a reverse proxy stays possible.
pub const MARKER_HEADER: &str = "keyholder-broker";

/// How long after the server records a request the broker may still read the
/// key. The audit match allows a minute between the two.
pub const READ_WITHIN_SECS: u64 = 30;

/// A token on its way between the two. It is wiped on drop and never printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// Wraps a token.
    #[must_use]
    pub fn new(s: String) -> Self {
        Self(Zeroizing::new(s))
    }

    /// The token.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// The token, without copying it.
    #[must_use]
    pub fn into_inner(self) -> Zeroizing<String> {
        self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(redacted)")
    }
}

/// A request an agent made of the broker, exactly as it came.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Begin {
    /// The agent's `kh_` token.
    pub token: Secret,
    /// The loan, as written in the URL.
    pub loan: String,
    /// The host, as written in the URL.
    pub host: String,
    /// The method.
    pub method: String,
    /// The path to forward, undecoded.
    pub path: String,
    /// The query, undecoded.
    pub query: Option<String>,
    /// The address the broker's socket saw.
    pub peer: IpAddr,
    /// The forwarding headers, which count only from a trusted proxy.
    pub forwarded: Vec<(String, String)>,
}

/// What the broker needs to carry out a request the server has recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// The recorded use. It covers one vault read.
    pub use_id: UseId,
    /// The key to read.
    pub key: KeyId,
    /// Its kind.
    pub kind: KeyKind,
    /// The loan's token. Used for that one read, then dropped.
    pub loan_token: Secret,
    /// The destination the loan was approved for.
    pub destination: Destination,
}

/// A machine asks for the value of a delivery that the owner approved (decision 0007).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deliver {
    /// The machine's `khh_` token.
    pub token: Secret,
    /// The delivery, as written in the URL.
    pub delivery: String,
    /// The address the broker's socket saw.
    pub peer: IpAddr,
    /// The forwarding headers, which count only from a trusted proxy.
    pub forwarded: Vec<(String, String)>,
}

/// What the broker needs to read one value and seal it for a machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivery {
    /// The recorded use. It covers one vault read.
    pub use_id: UseId,
    /// The key to read.
    pub key: KeyId,
    /// Its kind.
    pub kind: KeyKind,
    /// The loan's token. Used for that one read, then dropped.
    pub loan_token: Secret,
    /// The delivery document that the owner signed. It names the machine, the delivery, the key and what to seal to.
    pub document: String,
}

string_enum!(
    /// How a request ended.
    Outcome {
        /// The service answered, and the whole answer was passed on.
        Answered => "answered",
        /// The answer stopped part way: the agent left, the service stopped,
        /// or the loan ended.
        CutOff => "cut_off",
        /// The service could not be reached or did not answer properly.
        ServiceFailed => "service_failed",
        /// The vault read failed, so nothing was sent.
        VaultFailed => "vault_failed",
        /// The broker refused to send it, such as for a value that does not
        /// fit in a header.
        NotSent => "not_sent",
    }
);

/// How a request ended, for the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finish {
    /// The use [`Grant::use_id`] named.
    pub use_id: UseId,
    /// How it ended.
    pub outcome: Outcome,
    /// The service's status, if it answered.
    pub status: Option<u16>,
    /// Body bytes sent to the service.
    pub sent: u64,
    /// Body bytes that came back.
    pub received: u64,
}

/// Broker to server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ask", rename_all = "snake_case")]
pub enum Ask {
    /// May this request be made?
    Begin(Begin),
    /// It ended.
    Finish(Finish),
    /// May a request that is still running go on?
    Alive {
        /// Its use.
        use_id: UseId,
    },
    /// May this machine have the value of a delivery?
    Deliver(Deliver),
}

/// A refusal, in the shape the agent gets it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refused {
    /// The HTTP status.
    pub status: u16,
    /// A stable name.
    pub code: String,
    /// A sentence.
    pub message: String,
}

/// Server to broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub enum Answer {
    /// Recorded; go ahead.
    Go(Box<Grant>),
    /// No, for this reason.
    Refused(Refused),
    /// The finish is recorded.
    Done,
    /// Whether the request may go on.
    Alive {
        /// Whether it may.
        alive: bool,
    },
    /// Counted as fetched; read it and seal it.
    Deliver(Box<Delivery>),
}

/// A message too long to send, or one that is not valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadMessage;

impl fmt::Display for BadMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a message between the broker and the server is not valid")
    }
}

impl std::error::Error for BadMessage {}

/// A message with its length in front.
///
/// # Errors
///
/// [`BadMessage`] if it is over [`MAX_MESSAGE`].
pub fn encode<T: Serialize>(message: &T) -> Result<Zeroizing<Vec<u8>>, BadMessage> {
    encode_up_to(message, MAX_MESSAGE)
}

/// [`encode`] with another limit, for a channel with longer messages.
///
/// # Errors
///
/// [`BadMessage`] if it is over the limit.
pub fn encode_up_to<T: Serialize>(
    message: &T,
    most: usize,
) -> Result<Zeroizing<Vec<u8>>, BadMessage> {
    // Sized up front so that growing the buffer leaves no copy of a token behind.
    let mut out = Zeroizing::new(Vec::with_capacity(most + 4));
    out.extend_from_slice(&[0; 4]);
    serde_json::to_writer(&mut *out, message).map_err(|_| BadMessage)?;
    let len = out.len() - 4;
    if len > most {
        return Err(BadMessage);
    }
    let len = u32::try_from(len).map_err(|_| BadMessage)?;
    out[..4].copy_from_slice(&len.to_be_bytes());
    Ok(out)
}

/// The length of the message that follows these four bytes.
///
/// # Errors
///
/// [`BadMessage`] if it is over [`MAX_MESSAGE`].
pub fn message_len(prefix: [u8; 4]) -> Result<usize, BadMessage> {
    message_len_up_to(prefix, MAX_MESSAGE)
}

/// [`message_len`] with another limit.
///
/// # Errors
///
/// [`BadMessage`] if it is over the limit.
pub fn message_len_up_to(prefix: [u8; 4], most: usize) -> Result<usize, BadMessage> {
    usize::try_from(u32::from_be_bytes(prefix))
        .ok()
        .filter(|n| *n <= most)
        .ok_or(BadMessage)
}

/// Reads a message from its bytes, without the length.
///
/// # Errors
///
/// [`BadMessage`]. The reason is left out, since it could quote the message.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, BadMessage> {
    serde_json::from_slice(bytes).map_err(|_| BadMessage)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn begin(token: &str) -> Ask {
        Ask::Begin(Begin {
            token: Secret::new(token.into()),
            loan: "l_x".into(),
            host: "forge.example".into(),
            method: "GET".into(),
            path: "/".into(),
            query: None,
            peer: IpAddr::from([10, 0, 0, 7]),
            forwarded: vec![],
        })
    }

    #[test]
    fn round_trip() {
        let m = begin("kh_marker");
        let b = encode(&m).unwrap();
        let n = message_len(b[..4].try_into().unwrap()).unwrap();
        assert_eq!(n, b.len() - 4);
        assert_eq!(decode::<Ask>(&b[4..]).unwrap(), m);
    }

    #[test]
    fn debug_hides_tokens() {
        assert!(!format!("{:?} {:#?}", begin("kh_marker"), begin("kh_marker")).contains("marker"));
    }

    #[test]
    fn long_messages_are_refused() {
        assert_eq!(encode(&begin(&"x".repeat(MAX_MESSAGE))), Err(BadMessage));
        assert_eq!(message_len([0, 2, 0, 1]), Err(BadMessage));
        assert_eq!(message_len([0xff; 4]), Err(BadMessage));
    }
}
