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
    /// The vault, when one is configured. Without it the UI works and nothing is lent.
    pub vault: Option<kh_vault::VaultConfig>,
    /// The owner's time zone as minutes east of UTC, for a ceiling's hours.
    pub utc_offset_minutes: i32,
    /// The vault settings for the read-only observer token that runs the drift check. `None` when
    /// `KEYHOLDER_VAULT_OBSERVER_TOKEN_FILE` is unset: Keyholder runs, and says drift is not checked.
    pub observer: Option<kh_vault::VaultConfig>,
    /// Scheduled Raft snapshots, when `KEYHOLDER_VAULT_SNAPSHOT_TOKEN_FILE` and `KEYHOLDER_SNAPSHOT_DIR` are set.
    pub snapshots: Option<Snapshots>,
    /// The release's `clients.json`: the SHA-256 of each `kh` build, served at `/api/v1/client`.
    pub clients_file: Option<PathBuf>,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let origin = std::env::var("KEYHOLDER_ORIGIN")
            .context("KEYHOLDER_ORIGIN must be set, for example https://keyholder.internal")?;
        let bind = std::env::var("KEYHOLDER_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
        let data_dir = std::env::var("KEYHOLDER_DATA_DIR").unwrap_or_else(|_| "/data".into());
        let mut cfg = Self::new(&origin, &bind, data_dir.into())?;
        cfg.vault = vault_from_env(&cfg.data_dir)?;
        cfg.observer = match env_path("KEYHOLDER_VAULT_OBSERVER_TOKEN_FILE") {
            Some(t) => Some(other_token(
                cfg.vault.as_ref(),
                t,
                "KEYHOLDER_VAULT_OBSERVER_TOKEN_FILE",
            )?),
            None => None,
        };
        cfg.snapshots = snapshots_from_env(cfg.vault.as_ref())?;
        cfg.clients_file = std::env::var("KEYHOLDER_CLIENTS_FILE")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        if let Ok(v) = std::env::var("KEYHOLDER_UTC_OFFSET_MINUTES") {
            cfg.utc_offset_minutes = v
                .parse()
                .ok()
                .filter(|m: &i32| m.abs() <= 14 * 60)
                .context(
                    "KEYHOLDER_UTC_OFFSET_MINUTES must be minutes east of UTC, such as -360",
                )?;
        }
        Ok(cfg)
    }

    pub fn new(origin: &str, bind: &str, data_dir: PathBuf) -> anyhow::Result<Self> {
        let origin = parse_origin(origin)?;
        let bind = bind
            .parse()
            .context("KEYHOLDER_BIND must be an address and port, such as 10.0.0.5:8080")?;
        Ok(Self {
            origin,
            bind,
            data_dir,
            vault: None,
            observer: None,
            snapshots: None,
            utc_offset_minutes: 0,
            clients_file: None,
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

/// The vault settings: `KEYHOLDER_VAULT_ADDR`, `KEYHOLDER_VAULT_TOKEN_FILE` and, for https, `KEYHOLDER_VAULT_CA_FILE`.
/// Both of the first two or neither.
fn vault_from_env(data_dir: &std::path::Path) -> anyhow::Result<Option<kh_vault::VaultConfig>> {
    let addr = std::env::var("KEYHOLDER_VAULT_ADDR")
        .ok()
        .filter(|s| !s.is_empty());
    let token = std::env::var("KEYHOLDER_VAULT_TOKEN_FILE")
        .ok()
        .filter(|s| !s.is_empty());
    let (addr, token) = match (addr, token) {
        (None, None) => return Ok(None),
        (Some(a), Some(t)) => (a, t),
        _ => bail!("set both KEYHOLDER_VAULT_ADDR and KEYHOLDER_VAULT_TOKEN_FILE, or neither"),
    };
    let vc = kh_vault::VaultConfig {
        addr: Url::parse(&addr).context("KEYHOLDER_VAULT_ADDR is not a URL")?,
        ca_file: std::env::var("KEYHOLDER_VAULT_CA_FILE")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from),
        token_file: PathBuf::from(token),
        data_dir: data_dir.to_path_buf(),
        timeout: std::time::Duration::from_secs(10),
    };
    vc.validate()
        .map_err(|e| anyhow::anyhow!("vault settings: {e}"))?;
    Ok(Some(vc))
}

/// Where and how often Raft snapshots are taken.
#[derive(Clone, Debug)]
pub struct Snapshots {
    /// The vault settings with the snapshot-only token.
    pub vault: kh_vault::VaultConfig,
    /// `KEYHOLDER_SNAPSHOT_DIR`: the folder a backup tool copies off the host.
    pub dir: PathBuf,
    /// `KEYHOLDER_SNAPSHOT_KEEP`, default 14.
    pub keep: usize,
    /// `KEYHOLDER_SNAPSHOT_EVERY_HOURS`, default 24.
    pub every: std::time::Duration,
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var(name)
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

/// The lending vault settings with another token file, held to the same rules: in particular the file must not be
/// inside the data directory.
fn other_token(
    vault: Option<&kh_vault::VaultConfig>,
    token_file: PathBuf,
    name: &str,
) -> anyhow::Result<kh_vault::VaultConfig> {
    let Some(v) = vault else {
        bail!("{name} needs KEYHOLDER_VAULT_ADDR and KEYHOLDER_VAULT_TOKEN_FILE too");
    };
    let mut vc = v.clone();
    vc.token_file = token_file;
    vc.validate().map_err(|e| anyhow::anyhow!("{name}: {e}"))?;
    Ok(vc)
}

fn snapshots_from_env(vault: Option<&kh_vault::VaultConfig>) -> anyhow::Result<Option<Snapshots>> {
    let token = env_path("KEYHOLDER_VAULT_SNAPSHOT_TOKEN_FILE");
    let dir = env_path("KEYHOLDER_SNAPSHOT_DIR");
    let (token, dir) = match (token, dir) {
        (None, None) => return Ok(None),
        (Some(t), Some(d)) => (t, d),
        _ => bail!(
            "set both KEYHOLDER_VAULT_SNAPSHOT_TOKEN_FILE and KEYHOLDER_SNAPSHOT_DIR, or neither"
        ),
    };
    let number = |name: &str, default: u64, max: u64| -> anyhow::Result<u64> {
        match std::env::var(name).ok().filter(|s| !s.is_empty()) {
            None => Ok(default),
            Some(v) => v
                .parse()
                .ok()
                .filter(|n| (1..=max).contains(n))
                .with_context(|| format!("{name} must be a whole number from 1 to {max}")),
        }
    };
    let keep = usize::try_from(number("KEYHOLDER_SNAPSHOT_KEEP", 14, 1000)?).unwrap_or(14);
    let hours = number("KEYHOLDER_SNAPSHOT_EVERY_HOURS", 24, 24 * 7)?;
    Ok(Some(Snapshots {
        vault: other_token(vault, token, "KEYHOLDER_VAULT_SNAPSHOT_TOKEN_FILE")?,
        dir,
        keep,
        every: std::time::Duration::from_secs(hours * 3600),
    }))
}

impl Config {
    /// The key that seals alert channel URLs, from Keyholder's vault token file. `None` without a vault.
    pub fn alert_key(&self) -> anyhow::Result<Option<crate::sealed::AlertKey>> {
        self.vault
            .as_ref()
            .map(|v| crate::sealed::AlertKey::from_token_file(&v.token_file, &self.data_dir))
            .transpose()
    }
}

fn parse_origin(s: &str) -> anyhow::Result<Url> {
    let u = Url::parse(s).context("KEYHOLDER_ORIGIN is not a URL")?;
    if u.path() != "/" || u.query().is_some() || u.fragment().is_some() || !u.username().is_empty()
    {
        bail!(
            "KEYHOLDER_ORIGIN must be a bare origin such as https://keyholder.internal, with no path"
        );
    }
    let Some(host) = u.host_str() else {
        bail!("KEYHOLDER_ORIGIN has no host")
    };
    match u.scheme() {
        "https" => {}
        // Browsers only allow passkeys over plain HTTP on localhost, so allow nothing else.
        "http" if host == "localhost" => {}
        _ => bail!("KEYHOLDER_ORIGIN must use https (plain http is only allowed for localhost)"),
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
