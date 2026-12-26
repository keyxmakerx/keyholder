//! Settings, from the environment. The service's key isn't one: it comes from the server, after an owner's passkey.

use std::path::PathBuf;

use anyhow::Context as _;

/// The settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// `KEYHOLDER_WATCHER_SOCKET`: the server's Unix socket.
    pub socket: PathBuf,
    /// `KEYHOLDER_SERVER_UID`: the user the server runs as.
    pub server_uid: u32,
    /// `KEYHOLDER_WATCHER_DIR`: where the connected service and its key are kept.
    pub dir: PathBuf,
    /// `KEYHOLDER_WATCHER_CLAUDE`: the Claude Code program, if it is installed next to this one.
    pub claude: Option<PathBuf>,
    /// `KEYHOLDER_WATCHER_CLAUDE_DIR`: where it keeps its login. An owner signs in there, and nothing here reads it.
    pub claude_dir: PathBuf,
    /// `KEYHOLDER_WATCHER_CA_FILE`: more roots to trust, for a service with its own.
    pub ca: Option<PathBuf>,
}

impl Config {
    /// Reads the settings.
    ///
    /// # Errors
    ///
    /// A setting that can't be used.
    pub fn from_env() -> anyhow::Result<Self> {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        Ok(Self {
            socket: get("KEYHOLDER_WATCHER_SOCKET")
                .unwrap_or_else(|| "/run/keyholder-watcher/desk.sock".into())
                .into(),
            server_uid: get("KEYHOLDER_SERVER_UID")
                .unwrap_or_else(|| "65532".into())
                .parse()
                .context("KEYHOLDER_SERVER_UID must be a user id")?,
            dir: get("KEYHOLDER_WATCHER_DIR")
                .unwrap_or_else(|| "/watcher".into())
                .into(),
            claude: get("KEYHOLDER_WATCHER_CLAUDE").map(PathBuf::from),
            claude_dir: get("KEYHOLDER_WATCHER_CLAUDE_DIR")
                .unwrap_or_else(|| "/claude".into())
                .into(),
            ca: get("KEYHOLDER_WATCHER_CA_FILE").map(PathBuf::from),
        })
    }
}
