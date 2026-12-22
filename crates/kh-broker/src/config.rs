//! Settings, from the environment. The broker has no secret of its own, so none is read.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context as _, bail};
use url::Url;

/// The broker's settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// `KEYHOLDER_BROKER_ORIGIN`: the address agents use. It must not be Keyholder's own.
    pub origin: Url,
    /// `KEYHOLDER_ORIGIN`: Keyholder's address, which no key may be sent to.
    pub keyholder: Url,
    /// `KEYHOLDER_BROKER_BIND`: the address to listen on.
    pub bind: SocketAddr,
    /// `KEYHOLDER_BROKER_SOCKET`: the server's Unix socket.
    pub socket: PathBuf,
    /// `KEYHOLDER_SERVER_UID`: the user the server runs as.
    pub server_uid: u32,
    /// `KEYHOLDER_VAULT_ADDR`.
    pub vault: Url,
    /// `KEYHOLDER_VAULT_CA_FILE`.
    pub vault_ca: Option<PathBuf>,
}

impl Config {
    /// Reads the settings from the environment.
    ///
    /// # Errors
    ///
    /// A setting that is missing or not safe.
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
    }

    fn from(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let need = |k: &str| get(k).with_context(|| format!("{k} must be set"));
        let cfg = Self {
            origin: origin("KEYHOLDER_BROKER_ORIGIN", &need("KEYHOLDER_BROKER_ORIGIN")?)?,
            keyholder: origin("KEYHOLDER_ORIGIN", &need("KEYHOLDER_ORIGIN")?)?,
            bind: get("KEYHOLDER_BROKER_BIND")
                .unwrap_or_else(|| "127.0.0.1:8081".into())
                .parse()
                .context("KEYHOLDER_BROKER_BIND must be an address and port")?,
            socket: get("KEYHOLDER_BROKER_SOCKET")
                .unwrap_or_else(|| "/run/keyholder-broker/desk.sock".into())
                .into(),
            server_uid: get("KEYHOLDER_SERVER_UID")
                .unwrap_or_else(|| "65532".into())
                .parse()
                .context("KEYHOLDER_SERVER_UID must be a user id")?,
            vault: Url::parse(&need("KEYHOLDER_VAULT_ADDR")?)
                .context("KEYHOLDER_VAULT_ADDR is not a URL")?,
            vault_ca: get("KEYHOLDER_VAULT_CA_FILE").map(PathBuf::from),
        };
        if cfg.origin.origin() == cfg.keyholder.origin() {
            bail!(
                "KEYHOLDER_BROKER_ORIGIN must differ from KEYHOLDER_ORIGIN: answers from other services must not share Keyholder's origin"
            );
        }
        Ok(cfg)
    }

    /// The `Host` header agents send.
    #[must_use]
    pub fn host_header(&self) -> String {
        let host = self.origin.host_str().unwrap_or_default();
        match self.origin.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_owned(),
        }
    }

    /// Hosts no key may be sent to.
    #[must_use]
    pub fn never(&self) -> Vec<String> {
        [&self.origin, &self.keyholder, &self.vault]
            .iter()
            .filter_map(|u| u.host_str().map(str::to_owned))
            .collect()
    }
}

fn origin(name: &str, s: &str) -> anyhow::Result<Url> {
    let u = Url::parse(s).with_context(|| format!("{name} is not a URL"))?;
    let bare = u.path() == "/"
        && u.query().is_none()
        && u.fragment().is_none()
        && u.username().is_empty()
        && u.password().is_none();
    if !bare {
        bail!("{name} must be a bare origin, such as https://broker.internal, with no path");
    }
    match (u.scheme(), u.host_str()) {
        ("https", Some(_)) | ("http", Some("localhost")) => Ok(u),
        _ => bail!("{name} must use https (plain http is only allowed for localhost)"),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn with(change: &[(&str, &str)]) -> anyhow::Result<Config> {
        Config::from(|k| {
            let base = [
                ("KEYHOLDER_BROKER_ORIGIN", "https://broker.internal:8443"),
                ("KEYHOLDER_ORIGIN", "https://keyholder.internal"),
                ("KEYHOLDER_VAULT_ADDR", "https://openbao:8200"),
            ];
            change
                .iter()
                .chain(&base)
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_owned())
        })
    }

    #[test]
    fn settings() {
        let c = with(&[]).unwrap();
        assert_eq!(c.host_header(), "broker.internal:8443");
        assert_eq!(c.server_uid, 65532);
        assert_eq!(
            c.never(),
            ["broker.internal", "keyholder.internal", "openbao"]
        );
        for bad in [
            ("KEYHOLDER_BROKER_ORIGIN", "https://keyholder.internal"),
            ("KEYHOLDER_BROKER_ORIGIN", "http://broker.internal"),
            ("KEYHOLDER_BROKER_ORIGIN", "https://broker.internal/x"),
            ("KEYHOLDER_SERVER_UID", "root"),
        ] {
            assert!(with(&[bad]).is_err(), "{bad:?}");
        }
    }
}
