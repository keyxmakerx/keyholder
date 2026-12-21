//! Where the vault is and how Keyholder authenticates to it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use url::{Host, Url};

use crate::error::VaultError;

/// Connection settings for the vault.
#[derive(Debug, Clone)]
pub struct VaultConfig {
    /// The vault's address. `https://`, or `http://` to a loopback address only.
    pub addr: Url,
    /// PEM file with the CA that signed the vault's certificate. Only this CA is trusted; the
    /// system roots are not. Required for `https://`.
    pub ca_file: Option<PathBuf>,
    /// File holding Keyholder's own vault token. Must not be inside `data_dir`, because the token
    /// is also the key material for the token files that live there.
    pub token_file: PathBuf,
    /// Keyholder's data directory (`/data` in the container).
    pub data_dir: PathBuf,
    /// Timeout for one request.
    pub timeout: Duration,
}

impl VaultConfig {
    /// Checks the settings before anything is sent.
    ///
    /// # Errors
    /// [`VaultError::Config`] if the address is not HTTPS (or HTTP to loopback), if HTTPS has no
    /// CA file, or if the token file is inside the data directory.
    pub fn validate(&self) -> Result<(), VaultError> {
        validate_addr(&self.addr, self.ca_file.is_some())?;
        if is_inside(&self.token_file, &self.data_dir)? {
            return Err(VaultError::Config(
                "the vault token file must not be inside the data directory".into(),
            ));
        }
        Ok(())
    }
}

/// Checks an address: `https` with a CA file, or `http` to loopback, and nothing but the address.
pub(crate) fn validate_addr(addr: &Url, has_ca: bool) -> Result<(), VaultError> {
    match addr.scheme() {
        "https" => {
            if !has_ca {
                return Err(VaultError::Config(
                    "an https address needs a CA file".into(),
                ));
            }
        }
        "http" => {
            let loopback = match addr.host() {
                Some(Host::Ipv4(ip)) => ip.is_loopback(),
                Some(Host::Ipv6(ip)) => ip.is_loopback(),
                Some(Host::Domain(d)) => d == "localhost",
                None => false,
            };
            if !loopback {
                return Err(VaultError::Config(
                    "plain http is allowed to a loopback address only".into(),
                ));
            }
        }
        _ => {
            return Err(VaultError::Config(
                "the address must be http or https".into(),
            ));
        }
    }
    if !addr.username().is_empty() || addr.password().is_some() {
        return Err(VaultError::Config(
            "the address must not hold credentials".into(),
        ));
    }
    if addr.query().is_some() || addr.fragment().is_some() {
        return Err(VaultError::Config(
            "the address must not have a query or fragment".into(),
        ));
    }
    Ok(())
}

/// Whether `path` resolves to somewhere inside `dir`, following symlinks.
fn is_inside(path: &Path, dir: &Path) -> Result<bool, VaultError> {
    let path = path
        .canonicalize()
        .map_err(|_| VaultError::Config("the vault token file cannot be opened".into()))?;
    let dir = dir
        .canonicalize()
        .map_err(|_| VaultError::Config("the data directory does not exist".into()))?;
    Ok(path.starts_with(dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(addr: &str, token: PathBuf, data: PathBuf, ca: bool) -> VaultConfig {
        VaultConfig {
            addr: Url::parse(addr).unwrap_or_else(|_| unreachable!()),
            ca_file: ca.then(|| PathBuf::from("/ca.pem")),
            token_file: token,
            data_dir: data,
            timeout: Duration::from_secs(5),
        }
    }

    #[test]
    fn refuses_unsafe_settings() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let data = root.path().join("data");
        let secrets = root.path().join("secrets");
        std::fs::create_dir_all(&data)?;
        std::fs::create_dir_all(&secrets)?;
        let outside = secrets.join("token");
        let inside = data.join("token");
        std::fs::write(&outside, "t")?;
        std::fs::write(&inside, "t")?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&inside, secrets.join("link"))?;

        assert!(
            cfg(
                "https://bao.internal:8200",
                outside.clone(),
                data.clone(),
                true
            )
            .validate()
            .is_ok()
        );
        assert!(
            cfg(
                "http://127.0.0.1:8200",
                outside.clone(),
                data.clone(),
                false
            )
            .validate()
            .is_ok()
        );
        assert!(
            cfg(
                "https://bao.internal:8200",
                outside.clone(),
                data.clone(),
                false
            )
            .validate()
            .is_err()
        );
        assert!(
            cfg("http://10.0.0.5:8200", outside.clone(), data.clone(), false)
                .validate()
                .is_err()
        );
        assert!(
            cfg(
                "http://u:p@127.0.0.1:8200",
                outside.clone(),
                data.clone(),
                false
            )
            .validate()
            .is_err()
        );
        assert!(
            cfg("https://bao.internal:8200", inside, data.clone(), true)
                .validate()
                .is_err()
        );
        #[cfg(unix)]
        assert!(
            cfg(
                "https://bao.internal:8200",
                secrets.join("link"),
                data,
                true
            )
            .validate()
            .is_err()
        );
        Ok(())
    }
}
