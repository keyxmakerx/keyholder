//! Server configuration from the environment. Secrets are only ever read from `*_FILE` paths.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context as _, bail};
use url::Url;

#[derive(Clone, Debug)]
pub struct Config {
    /// The one origin the UI is served on, such as `https://keyholder.internal`. Passkeys are bound to its host.
    pub origin: Url,
    /// The address to listen on. It should be a private or mesh address, never a public one.
    pub bind: SocketAddr,
    /// Where the database lives. Nothing in it can read a key on its own.
    pub data_dir: PathBuf,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let origin = std::env::var("KH_ORIGIN")
            .context("KH_ORIGIN must be set, for example https://keyholder.internal")?;
        let bind = std::env::var("KH_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
        let data_dir = std::env::var("KH_DATA_DIR").unwrap_or_else(|_| "/data".into());
        Self::new(&origin, &bind, data_dir.into())
    }

    pub fn new(origin: &str, bind: &str, data_dir: PathBuf) -> anyhow::Result<Self> {
        let origin = parse_origin(origin)?;
        let bind = bind
            .parse()
            .context("KH_BIND must be an address and port, such as 10.0.0.5:8080")?;
        Ok(Self {
            origin,
            bind,
            data_dir,
        })
    }

    /// The WebAuthn relying party id: the origin's host.
    pub fn rp_id(&self) -> &str {
        self.origin.host_str().unwrap_or_default()
    }

    /// The origin as the browser sends it in the `Origin` header, with no trailing slash.
    pub fn origin_str(&self) -> String {
        self.origin.origin().ascii_serialization()
    }

    /// The value the `Host` header must have.
    pub fn host_header(&self) -> String {
        let host = self.origin.host_str().unwrap_or_default();
        match self.origin.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_owned(),
        }
    }

    pub fn database_path(&self) -> PathBuf {
        self.data_dir.join("keyholder.sqlite3")
    }
}

fn parse_origin(s: &str) -> anyhow::Result<Url> {
    let u = Url::parse(s).context("KH_ORIGIN is not a URL")?;
    if u.path() != "/" || u.query().is_some() || u.fragment().is_some() || !u.username().is_empty()
    {
        bail!("KH_ORIGIN must be a bare origin such as https://keyholder.internal, with no path");
    }
    let Some(host) = u.host_str() else {
        bail!("KH_ORIGIN has no host")
    };
    match u.scheme() {
        "https" => {}
        // Browsers only allow passkeys over plain HTTP on localhost, so allow nothing else.
        "http" if host == "localhost" => {}
        _ => bail!("KH_ORIGIN must use https (plain http is only allowed for localhost)"),
    }
    Ok(u)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        let c = Config::new("https://kh.internal:8443", "127.0.0.1:1", "/tmp".into()).unwrap();
        assert_eq!(c.rp_id(), "kh.internal");
        assert_eq!(c.origin_str(), "https://kh.internal:8443");
        assert_eq!(c.host_header(), "kh.internal:8443");
        assert!(Config::new("http://kh.internal", "127.0.0.1:1", "/tmp".into()).is_err());
        assert!(Config::new("http://127.0.0.1:8080", "127.0.0.1:1", "/tmp".into()).is_err());
        assert!(Config::new("http://localhost:8080", "127.0.0.1:1", "/tmp".into()).is_ok());
        assert!(Config::new("https://kh.internal/app", "127.0.0.1:1", "/tmp".into()).is_err());
    }
}
