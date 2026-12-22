//! The broker's end of the channel to the server: a Unix socket, one message each way per
//! connection. The kernel says who is on the other end, and nothing is sent until it is the server.

use std::path::PathBuf;
use std::time::Duration;

use kh_core::desk::{self, Answer, Ask, BadMessage, Finish};
use kh_core::id::UseId;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

/// How long one exchange may take.
const TIMEOUT: Duration = Duration::from_secs(10);

/// Why the server could not be asked.
#[derive(Debug)]
pub enum DeskError {
    /// The socket is missing, closed or slow.
    Io(std::io::Error),
    /// Something else is listening on the socket.
    WrongPeer(u32),
    /// The answer was not valid.
    Bad,
}

impl std::fmt::Display for DeskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // The kind alone: this goes to the log, which holds no library's error text.
            Self::Io(e) => write!(
                f,
                "cannot reach the Keyholder server's socket: {}",
                e.kind()
            ),
            Self::WrongPeer(uid) => {
                write!(
                    f,
                    "the socket belongs to user {uid}, not the Keyholder server"
                )
            }
            Self::Bad => f.write_str("the Keyholder server's answer was not valid"),
        }
    }
}

impl std::error::Error for DeskError {}

impl From<std::io::Error> for DeskError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<BadMessage> for DeskError {
    fn from(_: BadMessage) -> Self {
        Self::Bad
    }
}

/// The server, as the broker reaches it.
#[derive(Debug, Clone)]
pub struct Desk {
    socket: PathBuf,
    server_uid: u32,
}

impl Desk {
    /// The server listening on `socket`, running as `server_uid`.
    #[must_use]
    pub fn new(socket: PathBuf, server_uid: u32) -> Self {
        Self { socket, server_uid }
    }

    /// Sends one message and reads the answer.
    ///
    /// # Errors
    ///
    /// [`DeskError`]. The message may or may not have been acted on.
    pub async fn ask(&self, ask: &Ask) -> Result<Answer, DeskError> {
        tokio::time::timeout(TIMEOUT, self.exchange(ask))
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
    }

    async fn exchange(&self, ask: &Ask) -> Result<Answer, DeskError> {
        let mut s = UnixStream::connect(&self.socket).await?;
        let uid = s.peer_cred()?.uid();
        if uid != self.server_uid {
            return Err(DeskError::WrongPeer(uid));
        }
        s.write_all(&desk::encode(ask)?).await?;
        let mut prefix = [0u8; 4];
        s.read_exact(&mut prefix).await?;
        let mut body = Zeroizing::new(vec![0u8; desk::message_len(prefix)?]);
        s.read_exact(&mut body).await?;
        Ok(desk::decode(&body)?)
    }

    /// Whether a running request may go on. If the server cannot be asked, it may not.
    pub async fn alive(&self, use_id: UseId) -> bool {
        matches!(
            self.ask(&Ask::Alive { use_id }).await,
            Ok(Answer::Alive { alive: true })
        )
    }

    /// Reports how a request ended, trying a few times. The server marks a request it never hears
    /// about as unknown.
    pub async fn finish(&self, finish: Finish) {
        for wait in [0, 1, 5, 15] {
            tokio::time::sleep(Duration::from_secs(wait)).await;
            match self.ask(&Ask::Finish(finish)).await {
                Ok(Answer::Done) => return,
                Ok(_) => break,
                Err(e) => tracing::warn!(error = %e, "could not report a finished request"),
            }
        }
        tracing::error!(use_id = %finish.use_id, "a finished request was not recorded");
    }
}
