//! Where `kh` finds its server and its token.
//!
//! | Setting | Flag | Environment | Default |
//! | --- | --- | --- | --- |
//! | server | `--server` | `KH_URL` | none |
//! | token file | `--token-file` | `KH_TOKEN_FILE` | `$XDG_CONFIG_HOME/keyholder/token` |
//! | token | | `KH_TOKEN` | read from the token file |
//! | CA file | `--ca-file` | `KH_CA_FILE` | the Mozilla roots |
//!
//! A token file must not be readable by group or others, as with SSH keys.
//! `kh run` removes every one of these variables from the child's
//! environment, so the command never sees the agent's token.

use std::path::{Path, PathBuf};

use crate::Error;
use crate::secret::Secret;

/// The environment variables `kh` reads. `kh run` strips all of them from the
/// child's environment.
pub const OWN_VARS: &[&str] = &["KH_URL", "KH_TOKEN", "KH_TOKEN_FILE", "KH_CA_FILE"];

/// The settings for one command.
#[derive(Debug)]
pub struct Settings {
    /// The server, as given.
    pub server: String,
    /// The agent's bearer token.
    pub token: Secret,
    /// A CA file to trust instead of the public roots.
    pub ca_file: Option<PathBuf>,
}

/// What the command line and environment gave.
#[derive(Debug, Default, Clone)]
pub struct Sources {
    /// `--server` or `KH_URL`.
    pub server: Option<String>,
    /// `--token-file` or `KH_TOKEN_FILE`.
    pub token_file: Option<PathBuf>,
    /// `KH_TOKEN`.
    pub token: Option<String>,
    /// `--ca-file` or `KH_CA_FILE`.
    pub ca_file: Option<PathBuf>,
}

impl Settings {
    /// Resolves the settings.
    ///
    /// # Errors
    /// [`Error::Config`] when the server or a usable token is missing.
    pub fn load(src: Sources) -> Result<Self, Error> {
        let server = src
            .server
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::Config("no server: set KH_URL or pass --server".into()))?;
        let token = match (src.token.filter(|t| !t.is_empty()), src.token_file) {
            (Some(t), _) => Secret::new(t),
            (None, Some(path)) => read_token_file(&path)?,
            (None, None) => {
                let path = default_token_file().ok_or_else(|| {
                    Error::Config("no token: set KH_TOKEN_FILE or pass --token-file".into())
                })?;
                read_token_file(&path)?
            }
        };
        check_token(&token)?;
        Ok(Self {
            server,
            token,
            ca_file: src.ca_file,
        })
    }
}

/// `$XDG_CONFIG_HOME/keyholder/token`, or the platform's equivalent.
#[must_use]
pub fn default_token_file() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            if cfg!(windows) {
                std::env::var_os("APPDATA").map(PathBuf::from)
            } else {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))
            }
        })?;
    Some(base.join("keyholder").join("token"))
}

fn read_token_file(path: &Path) -> Result<Secret, Error> {
    let shown = path.display();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path)
            .map_err(|_| Error::Config(format!("cannot read the token file {shown}")))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(Error::Config(format!(
                "the token file {shown} can be read by other users; run chmod 600 on it"
            )));
        }
    }
    let raw = zeroize::Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|_| Error::Config(format!("cannot read the token file {shown}")))?,
    );
    Ok(Secret::new(raw.trim().to_owned()))
}

fn check_token(token: &Secret) -> Result<(), Error> {
    let t = token.expose();
    let ok = t.len() > 3
        && t.len() <= 512
        && t.starts_with("kh_")
        && t.bytes().all(|b| b.is_ascii_graphic());
    if ok {
        Ok(())
    } else {
        Err(Error::Config(
            "the token is not a Keyholder token: it must start with kh_".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src(token: &str) -> Sources {
        Sources {
            server: Some("http://127.0.0.1:1".into()),
            token: Some(token.into()),
            ..Sources::default()
        }
    }

    #[test]
    fn needs_a_server_and_a_kh_token() {
        assert!(Settings::load(src("kh_abc")).is_ok());
        assert!(Settings::load(src("hvs.abc")).is_err());
        assert!(Settings::load(src("kh_a b")).is_err());
        let mut s = src("kh_abc");
        s.server = None;
        assert!(Settings::load(s).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_token_file_others_can_read() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "kh_abc\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut s = src("");
        s.token = None;
        s.token_file = Some(path.clone());
        assert!(Settings::load(s.clone()).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = Settings::load(s).unwrap();
        assert_eq!(loaded.token.expose(), "kh_abc");
    }
}
