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
    /// The vault's audit file, from `KEYHOLDER_VAULT_AUDIT_FILE`: each read in it is matched with an approved loan.
    /// `None`: Keyholder runs, and says reads are not matched.
    pub audit_file: Option<PathBuf>,
    /// Where the vault writes that file, as the vault itself sees it, from `KEYHOLDER_VAULT_AUDIT_FILE_IN_VAULT`.
    /// The drift check compares the audit device with it.
    pub audit_file_in_vault: String,
    /// The outside copy of the event log, when `KEYHOLDER_ANCHOR_URL` and `KEYHOLDER_ANCHOR_KEY_FILE` are set.
    pub anchor: Option<crate::anchor::AnchorConfig>,
    /// Scheduled Raft snapshots, when `KEYHOLDER_VAULT_SNAPSHOT_TOKEN_FILE` and `KEYHOLDER_SNAPSHOT_DIR` are set.
    pub snapshots: Option<Snapshots>,
    /// Set when the vault is configured but Keyholder has no tokens yet: the setup wizard initialises and lays out
    /// the vault, and writes the tokens into the secrets folder.
    pub vault_setup: Option<VaultSetupConfig>,
    /// The reverse proxies whose `X-Forwarded-For` is believed, from `KEYHOLDER_TRUSTED_PROXIES`. Agent tokens are
    /// bound to an address, so behind a proxy Keyholder has to know which hop to believe.
    pub trusted_proxies: Vec<kh_core::net::Net>,
    /// The release's `clients.json`: the SHA-256 of each `kh` build, served at `/api/v1/client`.
    pub clients_file: Option<PathBuf>,
    /// The HTTP broker, when `KEYHOLDER_BROKER_ORIGIN` is set.
    pub broker: Option<BrokerConfig>,
    /// The AI review, when `KEYHOLDER_WATCHER_SOCKET` is set. Nothing is reviewed until an owner connects a service.
    pub watcher: Option<WatcherConfig>,
}

/// How the server and `kh-watcher` find each other.
#[derive(Clone, Debug)]
pub struct WatcherConfig {
    /// `KEYHOLDER_WATCHER_SOCKET`: the socket the server makes for it.
    pub socket: PathBuf,
    /// `KEYHOLDER_WATCHER_UID`: the user it runs as. Nobody else may use the socket.
    pub uid: u32,
}

/// How the server and the broker find each other.
#[derive(Clone, Debug)]
pub struct BrokerConfig {
    /// `KEYHOLDER_BROKER_ORIGIN`: where agents reach the broker. Never Keyholder's own origin.
    pub origin: Url,
    /// `KEYHOLDER_BROKER_SOCKET`: the socket the server makes for the broker to ask on.
    pub socket: PathBuf,
    /// `KEYHOLDER_BROKER_UID`: the user the broker runs as. Nobody else may use the socket.
    pub uid: u32,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let origin = std::env::var("KEYHOLDER_ORIGIN")
            .context("KEYHOLDER_ORIGIN must be set, for example https://keyholder.internal")?;
        let bind = std::env::var("KEYHOLDER_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
        let data_dir = std::env::var("KEYHOLDER_DATA_DIR").unwrap_or_else(|_| "/data".into());
        let mut cfg = Self::new(&origin, &bind, data_dir.into())?;
        if let Ok(v) = std::env::var("KEYHOLDER_TRUSTED_PROXIES") {
            cfg.trusted_proxies = trusted_proxies(&v)?;
        }
        let secrets = secrets_dir(&cfg.data_dir)?;
        match vault_from_env(&cfg.data_dir, secrets.as_deref())? {
            VaultEnv::None => {}
            VaultEnv::Ready(v) => cfg.vault = Some(v),
            VaultEnv::Setup(s) => {
                // Nothing else can start before the tokens exist; the wizard writes all three.
                cfg.vault_setup = Some(s);
                cfg.clients_file = env_path("KEYHOLDER_CLIENTS_FILE");
                return Ok(cfg);
            }
        }
        cfg.observer = match token_path(
            "KEYHOLDER_VAULT_OBSERVER_TOKEN_FILE",
            secrets.as_deref(),
            OBSERVER_TOKEN,
        )
        .filter(|p| p.exists() || std::env::var("KEYHOLDER_VAULT_OBSERVER_TOKEN_FILE").is_ok())
        {
            Some(t) => Some(other_token(
                cfg.vault.as_ref(),
                t,
                "KEYHOLDER_VAULT_OBSERVER_TOKEN_FILE",
            )?),
            None => None,
        };
        cfg.anchor = anchor_from_env()?;
        cfg.audit_file = env_path("KEYHOLDER_VAULT_AUDIT_FILE");
        if let Some(p) = std::env::var("KEYHOLDER_VAULT_AUDIT_FILE_IN_VAULT")
            .ok()
            .filter(|s| !s.is_empty())
        {
            cfg.audit_file_in_vault = p;
        }
        cfg.snapshots = snapshots_from_env(cfg.vault.as_ref(), secrets.as_deref())?;
        cfg.broker = broker_from_env(&cfg.origin)?;
        cfg.watcher = watcher_from_env(cfg.broker.as_ref())?;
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
            audit_file: None,
            audit_file_in_vault: kh_vault::layout::DEFAULT_AUDIT_FILE.to_owned(),
            anchor: None,
            snapshots: None,
            vault_setup: None,
            utc_offset_minutes: 0,
            trusted_proxies: Vec::new(),
            clients_file: None,
            broker: None,
            watcher: None,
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

    /// The hosts no key may be sent to, with whose they are.
    #[must_use]
    pub fn own_hosts(&self) -> Vec<(&'static str, String)> {
        let host = |u: &Url| u.host_str().map(str::to_ascii_lowercase);
        let mut out = Vec::new();
        out.extend(host(&self.origin).map(|h| ("Keyholder", h)));
        if let Some(b) = &self.broker {
            out.extend(host(&b.origin).map(|h| ("its broker", h)));
        }
        if let Some(v) = &self.vault {
            out.extend(host(&v.addr).map(|h| ("the vault", h)));
        }
        out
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

/// The file names the setup wizard writes in `KEYHOLDER_SECRETS_DIR`, and the defaults read from it.
pub const LENDING_TOKEN: &str = "vault-token";
pub const OBSERVER_TOKEN: &str = "observer-token";
pub const SNAPSHOT_TOKEN: &str = "snapshot-token";

/// What the setup wizard needs to initialise and lay out a vault.
#[derive(Clone, Debug)]
pub struct VaultSetupConfig {
    /// The vault's address and CA. Its `token_file` is where the lending token will be written.
    pub vault: kh_vault::VaultConfig,
    /// `KEYHOLDER_SECRETS_DIR`: writable, outside the data directory.
    pub secrets_dir: PathBuf,
}

impl VaultSetupConfig {
    pub fn lending_file(&self) -> PathBuf {
        self.vault.token_file.clone()
    }
    pub fn observer_file(&self) -> PathBuf {
        token_path(
            "KEYHOLDER_VAULT_OBSERVER_TOKEN_FILE",
            Some(&self.secrets_dir),
            OBSERVER_TOKEN,
        )
        .unwrap_or_else(|| self.secrets_dir.join(OBSERVER_TOKEN))
    }
    pub fn snapshot_file(&self) -> PathBuf {
        token_path(
            "KEYHOLDER_VAULT_SNAPSHOT_TOKEN_FILE",
            Some(&self.secrets_dir),
            SNAPSHOT_TOKEN,
        )
        .unwrap_or_else(|| self.secrets_dir.join(SNAPSHOT_TOKEN))
    }
}

/// `KEYHOLDER_SECRETS_DIR`, which must exist and must not be inside the data directory.
fn secrets_dir(data_dir: &std::path::Path) -> anyhow::Result<Option<PathBuf>> {
    let Some(dir) = env_path("KEYHOLDER_SECRETS_DIR") else {
        return Ok(None);
    };
    let real = dir
        .canonicalize()
        .with_context(|| format!("KEYHOLDER_SECRETS_DIR {} does not exist", dir.display()))?;
    std::fs::create_dir_all(data_dir).ok();
    if let Ok(data) = data_dir.canonicalize()
        && (real.starts_with(&data) || data.starts_with(&real))
    {
        bail!("KEYHOLDER_SECRETS_DIR must not be inside the data directory, nor hold it");
    }
    Ok(Some(dir))
}

/// A token file's path: its own variable, or its default name in the secrets folder.
fn token_path(var: &str, secrets: Option<&std::path::Path>, name: &str) -> Option<PathBuf> {
    env_path(var).or_else(|| secrets.map(|d| d.join(name)))
}

enum VaultEnv {
    None,
    Ready(kh_vault::VaultConfig),
    Setup(VaultSetupConfig),
}

/// The vault settings: `KEYHOLDER_VAULT_ADDR`, `KEYHOLDER_VAULT_TOKEN_FILE` (or `vault-token` in
/// `KEYHOLDER_SECRETS_DIR`) and, for https, `KEYHOLDER_VAULT_CA_FILE`. With a secrets folder and no token in it yet,
/// the wizard sets the vault up.
fn vault_from_env(
    data_dir: &std::path::Path,
    secrets: Option<&std::path::Path>,
) -> anyhow::Result<VaultEnv> {
    let addr = std::env::var("KEYHOLDER_VAULT_ADDR")
        .ok()
        .filter(|s| !s.is_empty());
    let token = token_path("KEYHOLDER_VAULT_TOKEN_FILE", secrets, LENDING_TOKEN);
    let (addr, token) = match (addr, token) {
        (None, None) => return Ok(VaultEnv::None),
        (None, Some(_)) if std::env::var("KEYHOLDER_VAULT_TOKEN_FILE").is_err() => {
            return Ok(VaultEnv::None);
        }
        (Some(a), Some(t)) => (a, t),
        _ => bail!(
            "set KEYHOLDER_VAULT_ADDR with KEYHOLDER_VAULT_TOKEN_FILE or KEYHOLDER_SECRETS_DIR, or none of them"
        ),
    };
    let vc = kh_vault::VaultConfig {
        addr: Url::parse(&addr).context("KEYHOLDER_VAULT_ADDR is not a URL")?,
        ca_file: env_path("KEYHOLDER_VAULT_CA_FILE"),
        token_file: token,
        data_dir: data_dir.to_path_buf(),
        timeout: std::time::Duration::from_secs(10),
    };
    if !vc.token_file.exists()
        && let Some(dir) = secrets
    {
        // Setup mode. The token file does not exist yet, so check the address and the folder it will be in.
        let probe = kh_vault::VaultConfig {
            token_file: dir.to_path_buf(),
            ..vc.clone()
        };
        probe
            .validate()
            .map_err(|e| anyhow::anyhow!("vault settings: {e}"))?;
        return Ok(VaultEnv::Setup(VaultSetupConfig {
            vault: vc,
            secrets_dir: dir.to_path_buf(),
        }));
    }
    vc.validate()
        .map_err(|e| anyhow::anyhow!("vault settings: {e}"))?;
    Ok(VaultEnv::Ready(vc))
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

/// The watcher's settings: `KEYHOLDER_WATCHER_SOCKET` turns it on.
fn watcher_from_env(broker: Option<&BrokerConfig>) -> anyhow::Result<Option<WatcherConfig>> {
    let Some(socket) = env_path("KEYHOLDER_WATCHER_SOCKET") else {
        return Ok(None);
    };
    let uid = match std::env::var("KEYHOLDER_WATCHER_UID") {
        Ok(v) if !v.is_empty() => v
            .parse()
            .context("KEYHOLDER_WATCHER_UID must be a user id")?,
        _ => 65531,
    };
    if uid == rustix::process::geteuid().as_raw() || broker.is_some_and(|b| b.uid == uid) {
        bail!("kh-watcher must run as another user than Keyholder and its broker, not as {uid}");
    }
    Ok(Some(WatcherConfig { socket, uid }))
}

/// The broker's settings: `KEYHOLDER_BROKER_ORIGIN` turns it on.
fn broker_from_env(own: &Url) -> anyhow::Result<Option<BrokerConfig>> {
    let Ok(origin) = std::env::var("KEYHOLDER_BROKER_ORIGIN") else {
        return Ok(None);
    };
    if origin.is_empty() {
        return Ok(None);
    }
    let uid = match std::env::var("KEYHOLDER_BROKER_UID") {
        Ok(v) if !v.is_empty() => v
            .parse()
            .context("KEYHOLDER_BROKER_UID must be a user id")?,
        _ => 65533,
    };
    let me = rustix::process::geteuid().as_raw();
    if uid == me {
        bail!("the broker must run as another user than Keyholder: both are user {uid}");
    }
    broker(own, &origin, env_path("KEYHOLDER_BROKER_SOCKET"), uid).map(Some)
}

fn broker(
    own: &Url,
    origin: &str,
    socket: Option<PathBuf>,
    uid: u32,
) -> anyhow::Result<BrokerConfig> {
    let origin = bare_origin("KEYHOLDER_BROKER_ORIGIN", origin)?;
    if origin.origin() == own.origin() {
        bail!(
            "KEYHOLDER_BROKER_ORIGIN must not be KEYHOLDER_ORIGIN: a page from a service would run as Keyholder"
        );
    }
    Ok(BrokerConfig {
        origin,
        socket: socket.unwrap_or_else(|| PathBuf::from("/run/keyholder-broker/desk.sock")),
        uid,
    })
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

fn snapshots_from_env(
    vault: Option<&kh_vault::VaultConfig>,
    secrets: Option<&std::path::Path>,
) -> anyhow::Result<Option<Snapshots>> {
    let token = token_path(
        "KEYHOLDER_VAULT_SNAPSHOT_TOKEN_FILE",
        secrets,
        SNAPSHOT_TOKEN,
    )
    .filter(|p| p.exists() || std::env::var("KEYHOLDER_VAULT_SNAPSHOT_TOKEN_FILE").is_ok());
    let dir = env_path("KEYHOLDER_SNAPSHOT_DIR");
    let explicit = std::env::var("KEYHOLDER_VAULT_SNAPSHOT_TOKEN_FILE").is_ok();
    let (token, dir) = match (token, dir) {
        (None, None) => return Ok(None),
        // The wizard writes a snapshot token in the secrets folder; without a folder for snapshots it goes unused.
        (Some(_), None) if !explicit => return Ok(None),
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

fn anchor_from_env() -> anyhow::Result<Option<crate::anchor::AnchorConfig>> {
    let url = std::env::var("KEYHOLDER_ANCHOR_URL")
        .ok()
        .filter(|s| !s.is_empty());
    match (url, env_path("KEYHOLDER_ANCHOR_KEY_FILE")) {
        (None, None) => Ok(None),
        (Some(u), Some(key_file)) => Ok(Some(crate::anchor::AnchorConfig {
            url: anchor_url(&u)?,
            key_file,
        })),
        _ => bail!("set both KEYHOLDER_ANCHOR_URL and KEYHOLDER_ANCHOR_KEY_FILE, or neither"),
    }
}

/// The outside copy's address. Not this machine: a copy beside the log can be changed with it.
fn anchor_url(s: &str) -> anyhow::Result<Url> {
    let u = Url::parse(s).context("KEYHOLDER_ANCHOR_URL is not a URL")?;
    if !matches!(u.scheme(), "http" | "https") || u.path() != "/" || u.query().is_some() {
        bail!("KEYHOLDER_ANCHOR_URL must be an address with no path, such as http://10.0.0.9:8099");
    }
    let here = match u.host() {
        Some(url::Host::Domain(d)) => d == "localhost" || d.ends_with(".localhost"),
        Some(url::Host::Ipv4(a)) => a.is_loopback() || a.is_unspecified(),
        Some(url::Host::Ipv6(a)) => a.is_loopback() || a.is_unspecified(),
        None => true,
    };
    if here {
        bail!(
            "KEYHOLDER_ANCHOR_URL must be another machine: whoever can change Keyholder's log here could change the copy too"
        );
    }
    Ok(u)
}

/// Addresses or ranges, separated by commas.
fn trusted_proxies(s: &str) -> anyhow::Result<Vec<kh_core::net::Net>> {
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| {
            kh_core::net::Net::parse(p).with_context(|| {
                format!("KEYHOLDER_TRUSTED_PROXIES: {p:?} is not an address or range, such as 10.0.0.2 or 172.18.0.0/16")
            })
        })
        .collect()
}

fn parse_origin(s: &str) -> anyhow::Result<Url> {
    bare_origin("KEYHOLDER_ORIGIN", s)
}

fn bare_origin(name: &str, s: &str) -> anyhow::Result<Url> {
    let u = Url::parse(s).with_context(|| format!("{name} is not a URL"))?;
    if u.path() != "/" || u.query().is_some() || u.fragment().is_some() || !u.username().is_empty()
    {
        bail!("{name} must be a bare origin such as https://keyholder.internal, with no path");
    }
    let Some(host) = u.host_str() else {
        bail!("{name} has no host")
    };
    match u.scheme() {
        "https" => {}
        // Browsers only allow passkeys over plain HTTP on localhost, so allow nothing else.
        "http" if host == "localhost" => {}
        _ => bail!("{name} must use https (plain http is only allowed for localhost)"),
    }
    Ok(u)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxies() {
        assert!(trusted_proxies("").unwrap().is_empty());
        assert_eq!(trusted_proxies("10.0.0.2, 172.18.0.0/16").unwrap().len(), 2);
        assert!(trusted_proxies("0.0.0.0/0").is_err());
        assert!(trusted_proxies("proxy.internal").is_err());
    }

    #[test]
    fn the_anchor_log_is_another_machine() {
        assert!(anchor_url("http://10.0.0.9:8099").is_ok());
        assert!(anchor_url("https://anchors.internal").is_ok());
        for bad in [
            "http://localhost:8099",
            "http://127.0.0.1:8099",
            "http://[::1]:8099",
            "http://0.0.0.0:8099",
            "http://10.0.0.9/v1",
            "ftp://10.0.0.9",
            "10.0.0.9",
        ] {
            assert!(anchor_url(bad).is_err(), "{bad}");
        }
    }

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

    #[test]
    fn the_broker_has_its_own_origin() {
        let mut c = Config::new("https://kh.internal", "127.0.0.1:1", "/tmp".into()).unwrap();
        for bad in [
            "https://kh.internal",
            "https://kh.internal:443/",
            "http://broker.internal",
            "https://broker.internal/x",
            "broker.internal",
        ] {
            assert!(broker(&c.origin, bad, None, 65533).is_err(), "{bad}");
        }
        // Another port is another origin.
        assert!(broker(&c.origin, "https://kh.internal:8443", None, 65533).is_ok());
        c.broker = Some(broker(&c.origin, "https://Broker.internal", None, 65533).unwrap());
        assert_eq!(
            c.own_hosts(),
            [
                ("Keyholder", "kh.internal".to_owned()),
                ("its broker", "broker.internal".to_owned())
            ]
        );
    }
}
