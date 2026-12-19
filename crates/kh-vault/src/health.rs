//! Seal state, Keyholder's own token, and the seal watcher (spec 4.7).

use std::time::Duration;

use reqwest::{Method, header::HeaderMap};
use serde::Deserialize;
use tokio::sync::watch;

use crate::client::{VaultClient, send};
use crate::error::VaultError;

/// The vault's state as `sys/health` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealState {
    /// Initialised and unsealed: keys can be lent.
    Unsealed,
    /// Sealed: nothing can be lent or read until a person unseals it.
    Sealed,
    /// Never initialised.
    Uninitialized,
    /// No answer.
    Unreachable,
}

#[derive(Deserialize)]
struct Health {
    initialized: bool,
    sealed: bool,
    #[serde(default)]
    version: String,
}

/// Lowest server major version Keyholder runs on by default. HashiCorp Vault 1.x treats a `*` that
/// reaches a path through the loan policy template as a glob (decision 0001).
pub const MIN_MAJOR_VERSION: u64 = 2;

/// The major version in a version string such as `2.7.1` or `1.21.4+ent`.
#[must_use]
pub fn major_version(version: &str) -> Option<u64> {
    version
        .trim_start_matches('v')
        .split('.')
        .next()?
        .parse()
        .ok()
}

/// What Keyholder's own token looks like to the vault.
#[derive(Debug, Clone, Deserialize)]
pub struct SelfToken {
    /// Seconds left; 0 for a token with no expiry.
    #[serde(default)]
    pub ttl: i64,
    /// Its policies.
    #[serde(default)]
    pub policies: Vec<String>,
    /// Whether it can be renewed.
    #[serde(default)]
    pub renewable: bool,
    /// The renewal period in seconds, for a periodic token.
    #[serde(default)]
    pub period: Option<i64>,
}

#[derive(Deserialize)]
struct Data<T> {
    data: T,
}

impl VaultClient {
    /// Asks `sys/health`, which needs no token.
    pub async fn seal_state(&self) -> SealState {
        let path = "sys/health?standbyok=true&perfstandbyok=true&sealedcode=200&uninitcode=200";
        let Ok(url) = self.url(path) else {
            return SealState::Unreachable;
        };
        match send(
            &self.http,
            Method::GET,
            url,
            "sys/health",
            None,
            None,
            HeaderMap::new(),
        )
        .await
        {
            Ok(a) if a.status.is_success() => match serde_json::from_slice::<Health>(&a.body) {
                Ok(h) if !h.initialized => SealState::Uninitialized,
                Ok(h) if h.sealed => SealState::Sealed,
                Ok(_) => SealState::Unsealed,
                Err(_) => SealState::Unreachable,
            },
            _ => SealState::Unreachable,
        }
    }

    /// The server's version, from `sys/health`.
    ///
    /// # Errors
    /// Any vault or transport error, or no version in the answer.
    pub async fn server_version(&self) -> Result<String, VaultError> {
        let path = "sys/health?standbyok=true&perfstandbyok=true&sealedcode=200&uninitcode=200";
        let answer = send(
            &self.http,
            Method::GET,
            self.url(path)?,
            "sys/health",
            None,
            None,
            HeaderMap::new(),
        )
        .await?;
        let answer = crate::client::ok(answer, "sys/health")?;
        let h: Health = serde_json::from_slice(&answer.body).map_err(|_| VaultError::Response {
            path: "sys/health".into(),
            what: "body is not JSON",
        })?;
        if h.version.is_empty() {
            return Err(VaultError::Response {
                path: "sys/health".into(),
                what: "no version",
            });
        }
        Ok(h.version)
    }

    /// Refuses a server below version 2 (HashiCorp Vault 1.x) unless `allow_weak_vault` is set.
    /// Run it at start, before lending anything.
    ///
    /// # Errors
    /// [`VaultError::Config`] for a weak or unparseable version; any vault or transport error.
    pub async fn check_server(&self, allow_weak_vault: bool) -> Result<String, VaultError> {
        let version = self.server_version().await?;
        match major_version(&version) {
            Some(m) if m >= MIN_MAJOR_VERSION => Ok(version),
            Some(_) if allow_weak_vault => Ok(version),
            Some(_) => Err(VaultError::Config(format!(
                "vault version {version} treats '*' in templated policy paths as a glob; use OpenBao, \
                 or HashiCorp Vault 2 or later, or set allow_weak_vault"
            ))),
            None => Err(VaultError::Config(format!(
                "cannot read the vault version {version:?}"
            ))),
        }
    }

    /// Looks up this client's own token (`kh-self` or `kh-observe`).
    ///
    /// # Errors
    /// Any vault or transport error; a 403 means the token is invalid or lacks `kh-observe`.
    pub async fn lookup_self(&self) -> Result<SelfToken, VaultError> {
        Ok(self
            .call_json::<Data<SelfToken>>(Method::GET, "auth/token/lookup-self", None)
            .await?
            .data)
    }

    /// Renews this client's own token (`kh-self` or `kh-observe`). The token text does not change, so
    /// token files stay readable.
    ///
    /// # Errors
    /// Any vault or transport error.
    pub async fn renew_self(&self) -> Result<(), VaultError> {
        let path = "auth/token/renew-self";
        crate::client::ok(self.call(Method::POST, path, Some(b"{}")).await?, path)?;
        Ok(())
    }

    /// Whether keys can be lent now: unsealed, and the token is valid. This is `/readyz`.
    pub async fn ready(&self) -> bool {
        self.seal_state().await == SealState::Unsealed && self.lookup_self().await.is_ok()
    }

    /// Checks that this is a lending token with exactly `keyholder` and `kh-self`. Run it at start:
    /// a lending token with more rights than decision 0001 gives is refused.
    ///
    /// # Errors
    /// [`VaultError::Config`] naming the policies found, or any vault or transport error.
    pub async fn check_lending_token(&self) -> Result<SelfToken, VaultError> {
        let me = self.lookup_self().await?;
        if crate::drift::same_policies(&me.policies, &crate::drift::LENDING_POLICIES) {
            Ok(me)
        } else {
            Err(VaultError::Config(format!(
                "the lending token has policies {:?}, expected exactly {:?}",
                me.policies,
                crate::drift::LENDING_POLICIES
            )))
        }
    }

    /// Seals the vault: the first step of "Shut it all down". Needs `kh-self`.
    ///
    /// # Errors
    /// Any vault or transport error.
    pub async fn seal(&self) -> Result<(), VaultError> {
        let path = "sys/seal";
        crate::client::ok(self.call(Method::POST, path, None).await?, path)?;
        Ok(())
    }
}

/// What `/metrics` needs from the vault for one token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultMetrics {
    /// The seal state.
    pub seal: SealState,
    /// Seconds left on this client's token, if the lookup worked. 0 means no expiry.
    pub token_ttl_seconds: Option<i64>,
    /// Whether the token can be renewed.
    pub token_renewable: bool,
}

impl SealState {
    /// The `kh_vault_sealed` gauge: 1 unless the vault is known to be unsealed.
    #[must_use]
    pub fn sealed_gauge(self) -> u8 {
        u8::from(self != Self::Unsealed)
    }
}

impl VaultClient {
    /// The seal state and this client's token TTL, for `/metrics`. Never fails: an unreachable
    /// vault or an invalid token shows as `Unreachable` or a missing TTL.
    pub async fn metrics(&self) -> VaultMetrics {
        let seal = self.seal_state().await;
        let me = if seal == SealState::Unsealed {
            self.lookup_self().await.ok()
        } else {
            None
        };
        VaultMetrics {
            seal,
            token_ttl_seconds: me.as_ref().map(|t| t.ttl),
            token_renewable: me.is_some_and(|t| t.renewable),
        }
    }
}

/// Polls the seal state every `every` and publishes changes. The receiver starts at
/// [`SealState::Unreachable`] until the first answer. Stop it by dropping every receiver.
#[must_use]
pub fn watch_seal(
    client: std::sync::Arc<VaultClient>,
    every: Duration,
) -> watch::Receiver<SealState> {
    let (tx, rx) = watch::channel(SealState::Unreachable);
    tokio::spawn(async move {
        loop {
            let state = client.seal_state().await;
            tx.send_if_modified(|s| std::mem::replace(s, state) != state);
            tokio::select! {
                () = tokio::time::sleep(every) => {}
                () = tx.closed() => return,
            }
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::major_version;

    #[test]
    fn parses_major_versions() {
        assert_eq!(major_version("2.7.1"), Some(2));
        assert_eq!(major_version("1.21.4+ent"), Some(1));
        assert_eq!(major_version("v2.2.2"), Some(2));
        assert_eq!(major_version("garbage"), None);
    }
}
