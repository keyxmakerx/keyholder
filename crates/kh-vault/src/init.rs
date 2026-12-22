//! First-run setup through the API: initialise the vault, unseal it, lay it out as `deploy/openbao/setup.sh` does,
//! mint Keyholder's three tokens, and revoke the root token.
//!
//! This is the one time Keyholder holds root (threat model). The root token lives only in a [`VaultToken`] in
//! memory, for the few requests below, and is revoked before setup reports done. The unseal shares are returned
//! to be shown to a person once; nothing here writes them anywhere.

use std::fmt;

use reqwest::Method;
use reqwest::header::HeaderMap;
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::client::{ok, send};
use crate::layout::{
    KEYHOLDER_POLICY, KV_MAX_VERSIONS, KV_MOUNT, LOAN_ROLE, Layout, OBSERVE_POLICY, SELF_POLICY,
    SNAPSHOT_POLICY, USE_HEADER, loan_role,
};
use crate::secret::VaultToken;
use crate::unseal::UnsealShare;
use crate::{VaultClient, VaultConfig, VaultError};

/// Shares and threshold a person may pick.
pub const MAX_SHARES: u8 = 10;

/// What `sys/init` gave back: the unseal shares, to show once, and the root token.
pub struct Initialized {
    /// The unseal shares, base64.
    pub shares: Vec<Zeroizing<String>>,
    /// How many unseal the vault.
    pub threshold: u8,
    root: VaultToken,
}

impl fmt::Debug for Initialized {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Initialized")
            .field("shares", &self.shares.len())
            .field("threshold", &self.threshold)
            .field("root", &"redacted")
            .finish()
    }
}

#[derive(Deserialize)]
struct InitAnswer {
    keys_base64: Vec<String>,
    root_token: String,
}

/// Keyholder's three tokens, freshly minted.
pub struct Tokens {
    /// Lending: policies `keyholder` and `kh-self`.
    pub lending: VaultToken,
    /// The drift check: `kh-observe`.
    pub observer: VaultToken,
    /// Raft snapshots: `kh-snapshot`.
    pub snapshot: VaultToken,
}

impl fmt::Debug for Tokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tokens(redacted)")
    }
}

/// Checks a person's choice of shares and threshold.
///
/// # Errors
/// [`VaultError::Config`] with a sentence for the person.
pub fn check_shares(shares: u8, threshold: u8) -> Result<(), VaultError> {
    if !(1..=MAX_SHARES).contains(&shares) {
        return Err(VaultError::Config(format!(
            "pick from 1 to {MAX_SHARES} unseal keys"
        )));
    }
    if threshold < 1 || threshold > shares {
        return Err(VaultError::Config(
            "the number needed to unseal must be at least 1 and at most the number of keys".into(),
        ));
    }
    if shares > 1 && threshold == 1 {
        return Err(VaultError::Config(
            "with more than one key, ask for at least 2 to unseal, or any one lost sheet opens the vault"
                .into(),
        ));
    }
    Ok(())
}

impl VaultClient {
    /// A client with no token, for `sys/init` and the unseal calls.
    ///
    /// # Errors
    /// [`VaultError::Config`] if the address is unsafe or the CA cannot be read.
    pub fn without_token(config: &VaultConfig) -> Result<Self, VaultError> {
        Self::with_token(config, VaultToken::new(String::new()))
    }

    /// `sys/init` with Shamir shares. Refused by the vault once it is initialised.
    ///
    /// # Errors
    /// Any vault or transport error, or a bad choice of shares.
    pub async fn initialize(&self, shares: u8, threshold: u8) -> Result<Initialized, VaultError> {
        check_shares(shares, threshold)?;
        let path = "sys/init";
        let body = serde_json::to_vec(&json!({
            "secret_shares": shares,
            "secret_threshold": threshold,
        }))
        .map_err(|_| VaultError::Config("cannot encode the request".into()))?;
        let answer = send(
            &self.once,
            Method::PUT,
            self.url(path)?,
            path,
            None,
            Some(&body),
            HeaderMap::new(),
        )
        .await?;
        let answer = ok(answer, path)?;
        let parsed: InitAnswer =
            serde_json::from_slice(&answer.body).map_err(|_| VaultError::Response {
                path: path.into(),
                what: "body is not the expected init answer",
            })?;
        let InitAnswer {
            keys_base64,
            root_token,
        } = parsed;
        Ok(Initialized {
            shares: keys_base64.into_iter().map(Zeroizing::new).collect(),
            threshold,
            root: VaultToken::from_zeroizing(Zeroizing::new(root_token)),
        })
    }
}

impl Initialized {
    /// Unseals with the first `threshold` shares.
    ///
    /// # Errors
    /// Any vault or transport error, or the vault still sealed afterwards.
    pub async fn unseal(&self, vault: &VaultClient) -> Result<(), VaultError> {
        for s in self.shares.iter().take(usize::from(self.threshold)) {
            let share = UnsealShare::parse(s.clone())?;
            let p = vault.submit_unseal_share(&share).await?;
            if !p.sealed {
                return Ok(());
            }
        }
        Err(VaultError::Response {
            path: "sys/unseal".into(),
            what: "still sealed after the threshold of shares",
        })
    }

    /// A client holding the root token, for [`lay_out`] and [`mint_tokens`].
    ///
    /// # Errors
    /// [`VaultError::Config`] if the address is unsafe or the CA cannot be read.
    pub fn root_client(&self, config: &VaultConfig) -> Result<RootClient, VaultError> {
        Ok(RootClient(VaultClient::with_token(
            config,
            VaultToken::from_zeroizing(Zeroizing::new(self.root.expose().to_owned())),
        )?))
    }
}

/// A client holding the root token. Its only way out is [`RootClient::revoke`].
#[derive(Debug)]
pub struct RootClient(VaultClient);

impl RootClient {
    async fn write(&self, method: Method, path: &str, body: Value) -> Result<(), VaultError> {
        let bytes = serde_json::to_vec(&body)
            .map_err(|_| VaultError::Config("cannot encode the request".into()))?;
        ok(self.0.call(method, path, Some(&bytes)).await?, path)?;
        Ok(())
    }

    /// What `setup.sh` does: KV v2 at `kv/` keeping one version, the five policies, the loan role, and the use
    /// header audited in plain text. Safe to repeat. Returns the expected layout, for a drift check.
    ///
    /// # Errors
    /// The first vault or transport error.
    pub async fn lay_out(&self) -> Result<Layout, VaultError> {
        let mount = format!("sys/mounts/{KV_MOUNT}");
        if self
            .0
            .call(Method::GET, &mount, None)
            .await
            .and_then(|a| ok(a, &mount))
            .is_err()
        {
            self.write(
                Method::POST,
                &mount,
                json!({ "type": "kv", "options": { "version": "2" } }),
            )
            .await?;
        }
        // A new KV v2 mount upgrades itself for a moment after it is enabled, and refuses writes
        // until it is done.
        let config = format!("{KV_MOUNT}/config");
        let mut tries = 0;
        loop {
            match self
                .write(
                    Method::POST,
                    &config,
                    json!({ "max_versions": KV_MAX_VERSIONS }),
                )
                .await
            {
                Err(e) if tries < 30 && is_upgrading(&e) => {
                    tries += 1;
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
                done => break done?,
            }
        }
        let layout = Layout {
            token_auth_accessor: self.0.token_auth_accessor().await?,
            audit_devices: Layout::default_audit_devices(),
            allow_weak_vault: false,
        };
        for (name, text) in layout.policies() {
            self.write(
                Method::PUT,
                &format!("sys/policies/acl/{name}"),
                json!({ "policy": text }),
            )
            .await?;
        }
        self.write(
            Method::POST,
            &format!("auth/token/roles/{LOAN_ROLE}"),
            Value::Object(loan_role()),
        )
        .await?;
        self.write(
            Method::POST,
            &format!("sys/config/auditing/request-headers/{USE_HEADER}"),
            json!({ "hmac": false }),
        )
        .await?;
        Ok(layout)
    }

    async fn token(&self, name: &str, policies: &[&str]) -> Result<VaultToken, VaultError> {
        #[derive(Deserialize)]
        struct Auth {
            client_token: Zeroizing<String>,
        }
        #[derive(Deserialize)]
        struct Created {
            auth: Auth,
        }
        let path = "auth/token/create-orphan";
        let body = serde_json::to_vec(&json!({
            "policies": policies,
            "no_default_policy": true,
            "period": "168h",
            "display_name": name,
        }))
        .map_err(|_| VaultError::Config("cannot encode the request".into()))?;
        let created: Created = self.0.call_json(Method::POST, path, Some(&body)).await?;
        Ok(VaultToken::from_zeroizing(created.auth.client_token))
    }

    /// Keyholder's three periodic orphan tokens, as `setup.sh --token-out … --observer-token-out …
    /// --snapshot-token-out …` makes them.
    ///
    /// # Errors
    /// The first vault or transport error.
    pub async fn mint_tokens(&self) -> Result<Tokens, VaultError> {
        Ok(Tokens {
            lending: self
                .token("keyholder", &[KEYHOLDER_POLICY, SELF_POLICY])
                .await?,
            observer: self.token("kh-observer", &[OBSERVE_POLICY]).await?,
            snapshot: self.token("kh-snapshot", &[SNAPSHOT_POLICY]).await?,
        })
    }

    /// Whether the vault has at least one audit device. The root token can read `sys/audit`.
    ///
    /// # Errors
    /// Any vault or transport error.
    pub async fn has_audit_device(&self) -> Result<bool, VaultError> {
        let path = "sys/audit";
        let v: Value = self.0.call_json(Method::GET, path, None).await?;
        let devices = v.get("data").unwrap_or(&v);
        Ok(devices.as_object().is_some_and(|m| !m.is_empty()))
    }

    /// Trades the init root token for a short-lived one: one call makes an orphan token with the `root` policy that
    /// lives at most `ttl` and cannot be renewed, checks it, then revokes the init root token and confirms the vault
    /// no longer takes it. A crash after this leaves at worst a root token that dies within `ttl`.
    ///
    /// # Errors
    /// The child could not be made or is not bounded as asked, or the init root still works; `self` is then still
    /// the init root, so the step can be tried again.
    pub async fn bounded(
        &self,
        config: &VaultConfig,
        ttl: std::time::Duration,
    ) -> Result<RootClient, VaultError> {
        #[derive(Deserialize)]
        struct Auth {
            client_token: Zeroizing<String>,
        }
        #[derive(Deserialize)]
        struct Created {
            auth: Auth,
        }
        #[derive(Deserialize)]
        struct Looked {
            data: LookedData,
        }
        #[derive(Deserialize)]
        struct LookedData {
            #[serde(default)]
            explicit_max_ttl: u64,
            #[serde(default)]
            renewable: bool,
            #[serde(default)]
            policies: Vec<String>,
        }
        let secs = ttl.as_secs();
        let path = "auth/token/create-orphan";
        let body = serde_json::to_vec(&json!({
            "policies": ["root"],
            "ttl": format!("{secs}s"),
            "explicit_max_ttl": format!("{secs}s"),
            "renewable": false,
            "display_name": "keyholder-setup",
        }))
        .map_err(|_| VaultError::Config("cannot encode the request".into()))?;
        let created: Created = self.0.call_json(Method::POST, path, Some(&body)).await?;
        let child = RootClient(VaultClient::with_token(
            config,
            VaultToken::from_zeroizing(created.auth.client_token),
        )?);
        let check = "auth/token/lookup-self";
        let looked: Looked = child.0.call_json(Method::GET, check, None).await?;
        let d = looked.data;
        if d.explicit_max_ttl == 0
            || d.explicit_max_ttl > secs
            || d.renewable
            || !d.policies.iter().any(|p| p == "root")
        {
            let _ = child.revoke().await;
            return Err(VaultError::Response {
                path: check.into(),
                what: "the setup root token is not bounded as asked",
            });
        }
        self.revoke().await?;
        Ok(child)
    }

    /// Waits, up to `limit`, until the vault answers the root token: right after an unseal the vault can take a
    /// few seconds to become active.
    ///
    /// # Errors
    /// The last error once the time is up.
    pub async fn wait_active(&self, limit: std::time::Duration) -> Result<(), VaultError> {
        let path = "auth/token/lookup-self";
        let until = std::time::Instant::now() + limit;
        loop {
            let last = match self.0.call(Method::GET, path, None).await {
                Ok(a) => match ok(a, path) {
                    Ok(_) => return Ok(()),
                    Err(e) => e,
                },
                Err(e) => e,
            };
            if std::time::Instant::now() >= until {
                return Err(last);
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }

    /// Revokes the root token and confirms the vault no longer takes it. Safe to repeat.
    ///
    /// # Errors
    /// The revoke failed, or the token still works afterwards.
    pub async fn revoke(&self) -> Result<(), VaultError> {
        let check = "auth/token/lookup-self";
        if self.0.call(Method::GET, check, None).await?.status.as_u16() == 403 {
            return Ok(());
        }
        let path = "auth/token/revoke-self";
        ok(self.0.call(Method::POST, path, None).await?, path)?;
        let answer = self.0.call(Method::GET, check, None).await?;
        if answer.status.as_u16() == 403 {
            Ok(())
        } else {
            Err(VaultError::Response {
                path: check.into(),
                what: "the root token still works after it was revoked",
            })
        }
    }
}

/// The answer a KV v2 mount gives while it is still upgrading itself after being enabled.
fn is_upgrading(e: &VaultError) -> bool {
    matches!(e, VaultError::Status { status: 400, errors, .. }
        if errors.iter().any(|m| m.contains("Upgrading from non-versioned to versioned")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrading_mount_is_waited_for() {
        let status = |status, m: &str| VaultError::Status {
            path: "kv/config".into(),
            status,
            errors: vec![m.into()],
        };
        let upgrading = "Upgrading from non-versioned to versioned data. This backend will be \
                         unavailable for a brief period and will resume service shortly.";
        assert!(is_upgrading(&status(400, upgrading)));
        assert!(!is_upgrading(&status(403, upgrading)));
        assert!(!is_upgrading(&status(400, "permission denied")));
    }

    #[test]
    fn share_choices() {
        assert!(check_shares(3, 2).is_ok());
        assert!(check_shares(1, 1).is_ok());
        assert!(check_shares(5, 3).is_ok());
        assert!(check_shares(0, 0).is_err());
        assert!(check_shares(3, 4).is_err());
        assert!(check_shares(3, 1).is_err());
        assert!(check_shares(MAX_SHARES + 1, 2).is_err());
    }
}
